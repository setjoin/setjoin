----------------------- MODULE CalendarItipSharingLocks -----------------------
EXTENDS Naturals

CONSTANT WriteCount
VARIABLES reply, pinned, writes, liveAtWrite, revoke, sharing, survivor, deletion

rsvp == <<reply, pinned, writes, liveAtWrite>>
acl == <<sharing, survivor>>
vars == <<rsvp, revoke, acl, deletion>>

TypeOK ==
    /\ WriteCount = 2
    /\ reply \in {"start", "mailbox", "calendar", "event", "sent", "denied", "off"}
    /\ pinned \in BOOLEAN
    /\ writes \in 0..WriteCount
    /\ liveAtWrite \in BOOLEAN
    /\ revoke \in {"start", "user", "mailbox", "removed", "done", "missing", "off"}
    /\ sharing \in {"resolved", "checked", "mailbox", "calendar", "inserted",
                     "done", "missing"}
    /\ survivor \in BOOLEAN
    /\ deletion \in {"ready", "targetUser", "targetBox", "targetCascade", "targetGone",
                      "ownerUser", "ownerBox", "ownerCascade", "ownerGone",
                      "secondary", "secondaryBox", "secondaryCascade", "secondaryGone"}

\* Start after the unlocked identity lookup. Only a primary permits delegation.
Init ==
    /\ deletion \in {"ready", "secondary"}
    /\ reply = IF deletion = "ready" THEN "start" ELSE "off"
    /\ revoke = IF deletion = "ready" THEN "start" ELSE "off"
    /\ sharing = "resolved"
    /\ survivor = FALSE
    /\ pinned = FALSE
    /\ writes = 0
    /\ liveAtWrite = FALSE

\* Lock ownership lasts to transaction end. Retain the two positive lock
\* results as history after release so a later delete cannot rewrite a decision.
TargetBusy == deletion \in {"targetUser", "targetBox", "targetCascade"}
OwnerBusy == deletion \in {"ownerUser", "ownerBox", "ownerCascade"}
DeletingBox == deletion \in {"ownerBox", "ownerCascade", "secondaryBox", "secondaryCascade"}
BoxExists == deletion \notin {"ownerGone", "secondaryGone"}
GrantLive == BoxExists /\ deletion # "targetGone" /\ revoke \notin {"done", "off"}
ReplyBox == reply \in {"mailbox", "calendar", "event"}
ReplyGrant == pinned /\ reply # "sent"
ReplyCalendar == reply \in {"calendar", "event"}
RevokeUser == revoke \in {"user", "mailbox", "removed"}
RevokeBox == revoke \in {"mailbox", "removed"}
ShareUser == survivor /\ sharing \in {"checked", "mailbox", "calendar", "inserted"}
ShareBox == sharing \in {"mailbox", "calendar", "inserted"}
ShareCalendar == sharing \in {"calendar", "inserted"}

\* Each request names the transactions holding incompatible row locks.
Block(actor, held) == IF held THEN {actor} ELSE {}
BoxWriters == Block("owner", RevokeBox) \cup Block("admin", DeletingBox)
BoxReaders == Block("delegate", ReplyBox) \cup Block("sharer", ShareBox)
GrantWriters == Block("owner", revoke = "removed") \cup Block("admin", deletion = "targetCascade")

ReplyWait ==
    CASE reply = "start" -> BoxWriters
      [] reply = "mailbox" /\ ~pinned -> GrantWriters
      [] reply = "mailbox" /\ pinned -> Block("sharer", ShareCalendar)
      [] OTHER -> {}

RevokeWait ==
    CASE revoke = "start" -> Block("admin", OwnerBusy)
      [] revoke = "user" -> BoxReaders \cup Block("admin", DeletingBox)
      [] revoke = "mailbox" -> Block("delegate", ReplyGrant)
                               \cup Block("admin", deletion = "targetCascade")
      [] OTHER -> {}

ShareWait ==
    CASE sharing = "resolved" -> Block("admin", TargetBusy)
      [] sharing = "checked" -> BoxWriters
      [] sharing = "mailbox" -> Block("delegate", ReplyCalendar)
      [] OTHER -> {}

\* Before choosing a user the admin holds no contested row. Neither initial
\* request can close a cycle. Test its specific blocker at acquisition.
DeleteWait ==
    CASE deletion \in {"ownerUser", "secondary"} -> BoxReaders \cup Block("owner", RevokeBox)
      [] deletion = "targetBox" -> Block("delegate", ReplyGrant) \cup Block("owner", revoke = "removed")
      [] OTHER -> {}

Actors == {"delegate", "owner", "sharer", "admin"}
Waits(a) ==
    CASE a = "delegate" -> ReplyWait
      [] a = "owner" -> RevokeWait
      [] a = "sharer" -> ShareWait
      [] a = "admin" -> DeleteWait

\* A cycle exists exactly when some nonempty subset has no member free
\* of internal blockers, even if an unrelated transaction can still run.
NoLockOrderCycle ==
    \A team \in SUBSET Actors :
        team # {} => \E a \in team : Waits(a) \cap team = {}

NoRevokedDelegateRsvp ==
    writes > 0 => liveAtWrite /\ (reply = "sent" \/ (GrantLive /\ GrantWriters = {}))

GrantRequiredBeforeWrite ==
    writes > 0 => pinned /\ (reply = "sent" \/ (ReplyGrant /\ ReplyBox /\ ReplyCalendar))

NoSurvivingUserFkViolation ==
    /\ (sharing = "inserted" => survivor /\ BoxExists /\ deletion # "targetGone")
    /\ (ShareUser => ~TargetBusy /\ deletion # "targetGone")
    /\ (ShareBox => ~DeletingBox /\ BoxExists)

\* calendar_itip.sql:58-80. The helper locks the actual delegate row FOR
\* SHARE. An earlier manager lookup or a calendar ACL cannot supply this pin.
ReplyMailbox ==
    /\ reply = "start" /\ ReplyWait = {}
    /\ reply' = IF BoxExists THEN "mailbox" ELSE "denied"
    /\ UNCHANGED <<pinned, writes, liveAtWrite, revoke, acl, deletion>>

LockGrant ==
    /\ reply = "mailbox" /\ ~pinned
    /\ GrantWriters = {} /\ GrantLive
    /\ pinned' = TRUE
    /\ UNCHANGED <<reply, writes, liveAtWrite, revoke, acl, deletion>>

DenyReply ==
    /\ reply = "mailbox" /\ ~pinned /\ GrantWriters = {} /\ ~GrantLive
    /\ reply' = "denied"
    /\ UNCHANGED <<pinned, writes, liveAtWrite, revoke, acl, deletion>>

ReplyLockCalendar ==
    /\ reply = "mailbox" /\ pinned
    /\ ~ShareCalendar
    /\ reply' = "calendar"
    /\ UNCHANGED <<pinned, writes, liveAtWrite, revoke, acl, deletion>>

ReplyLockEvent ==
    /\ reply = "calendar"
    /\ reply' = "event"
    /\ UNCHANGED <<pinned, writes, liveAtWrite, revoke, acl, deletion>>

\* calendar_itip.sql:88-100. One UPDATE per transition, attendee first.
WriteReply ==
    /\ reply = "event" /\ writes < WriteCount
    /\ writes' = writes + 1
    /\ liveAtWrite' = GrantLive /\ (writes = 0 \/ liveAtWrite)
    /\ UNCHANGED <<reply, pinned, revoke, acl, deletion>>

CommitReply ==
    /\ reply = "event" /\ writes = WriteCount
    /\ reply' = "sent"
    /\ UNCHANGED <<pinned, writes, liveAtWrite, revoke, acl, deletion>>

\* mailbox_delegate_revoke.sql:17-56. Lock the owner, not the delegate.
LockOwner ==
    /\ revoke = "start" /\ RevokeWait = {}
    /\ revoke' = IF deletion = "ownerGone" THEN "missing" ELSE "user"
    /\ UNCHANGED <<rsvp, acl, deletion>>

RevokeMailbox ==
    /\ revoke = "user" /\ RevokeWait = {}
    /\ revoke' = "mailbox"
    /\ UNCHANGED <<rsvp, acl, deletion>>

RemoveGrant ==
    /\ revoke = "mailbox" /\ RevokeWait = {}
    /\ revoke' = IF GrantLive THEN "removed" ELSE "done"
    /\ UNCHANGED <<rsvp, acl, deletion>>

CommitRevoke ==
    /\ revoke = "removed"
    /\ revoke' = "done"
    /\ UNCHANGED <<rsvp, acl, deletion>>

\* calendar_sharing.sql:315-397. A missed user leaves the locked list empty.
CheckTarget ==
    /\ sharing = "resolved" /\ ShareWait = {}
    /\ survivor' = (deletion # "targetGone")
    /\ sharing' = "checked"
    /\ UNCHANGED <<rsvp, revoke, deletion>>

ShareMailbox ==
    /\ sharing = "checked" /\ ShareWait = {}
    /\ sharing' = IF BoxExists THEN "mailbox" ELSE "missing"
    /\ UNCHANGED <<rsvp, survivor, revoke, deletion>>

ShareLockCalendar ==
    /\ sharing = "mailbox" /\ ShareWait = {}
    /\ sharing' = "calendar"
    /\ UNCHANGED <<rsvp, survivor, revoke, deletion>>

WriteAcl ==
    /\ sharing = "calendar" /\ survivor
    /\ sharing' = "inserted"
    /\ UNCHANGED <<rsvp, survivor, revoke, deletion>>

CommitShare ==
    /\ (sharing = "inserted" \/ (sharing = "calendar" /\ ~survivor))
    /\ sharing' = "done"
    /\ UNCHANGED <<rsvp, survivor, revoke, deletion>>

\* rust_admin_user_delete.sql:14-39. The target's own mailbox is distinct
\* from the shared calendar's mailbox. Its private cleanup cannot block
\* these peers. DELETE users cascades to the grant and any calendar ACL.
LockTargetForDelete ==
    /\ deletion = "ready" /\ ~ShareUser
    /\ deletion' = "targetUser"
    /\ UNCHANGED <<rsvp, revoke, acl>>

LockTargetMailbox ==
    /\ deletion = "targetUser"
    /\ deletion' = "targetBox"
    /\ UNCHANGED <<rsvp, revoke, acl>>

CascadeTarget ==
    /\ deletion = "targetBox" /\ DeleteWait = {}
    /\ deletion' = "targetCascade"
    /\ UNCHANGED <<rsvp, revoke, acl>>

LockOwnerForDelete ==
    /\ deletion = "ready" /\ ~RevokeUser
    /\ deletion' = "ownerUser"
    /\ UNCHANGED <<rsvp, revoke, acl>>

\* rust_admin_mailbox_delete.sql:11-21 also takes the mailbox FOR UPDATE.
LockCalendarMailbox ==
    /\ deletion \in {"ownerUser", "secondary"} /\ DeleteWait = {}
    /\ deletion' = IF deletion = "ownerUser" THEN "ownerBox" ELSE "secondaryBox"
    /\ UNCHANGED <<rsvp, revoke, acl>>

CascadeMailbox ==
    /\ deletion \in {"ownerBox", "secondaryBox"}
    /\ deletion' = IF deletion = "ownerBox" THEN "ownerCascade" ELSE "secondaryCascade"
    /\ UNCHANGED <<rsvp, revoke, acl>>

CommitDelete ==
    /\ deletion \in {"targetCascade", "ownerCascade", "secondaryCascade"}
    /\ deletion' = CASE deletion = "targetCascade" -> "targetGone"
                     [] deletion = "ownerCascade" -> "ownerGone"
                     [] deletion = "secondaryCascade" -> "secondaryGone"
    /\ UNCHANGED <<rsvp, revoke, acl>>

Done ==
    /\ reply \in {"sent", "denied", "off"}
    /\ revoke \in {"done", "missing", "off"}
    /\ sharing \in {"done", "missing"}
    /\ deletion \in {"targetGone", "ownerGone", "secondaryGone"}
    /\ UNCHANGED vars

Next ==
    \/ ReplyMailbox
    \/ LockGrant
    \/ DenyReply
    \/ ReplyLockCalendar
    \/ ReplyLockEvent
    \/ WriteReply
    \/ CommitReply
    \/ LockOwner
    \/ RevokeMailbox
    \/ RemoveGrant
    \/ CommitRevoke
    \/ CheckTarget
    \/ ShareMailbox
    \/ ShareLockCalendar
    \/ WriteAcl
    \/ CommitShare
    \/ LockTargetForDelete
    \/ LockTargetMailbox
    \/ CascadeTarget
    \/ LockOwnerForDelete
    \/ LockCalendarMailbox
    \/ CascadeMailbox
    \/ CommitDelete
    \/ Done
=============================================================================
