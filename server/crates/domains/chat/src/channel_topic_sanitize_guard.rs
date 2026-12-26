//! Preflight a channel metadata patch against a fresh server snapshot.
//! Recheck access and archive state under the channel lock when writing.
//! Validation preserves the original UTF-8 and never logs or copies the text.
#![forbid(unsafe_code)]

pub use crate::reaction_pin_policy::{Actor, Channel, Membership, Role};
pub use crate::thread_lock_acl_guard::Origin;

pub const MAX_NAME_BYTES: usize = 200;
pub const MAX_TOPIC_BYTES: usize = 1_024;
pub const MAX_PURPOSE_BYTES: usize = 4_096;

/// Verified principal and server-resolved channel. Omit membership for
/// revoked, departed or unentitled users.
#[derive(Clone, Copy)]
pub struct ChannelTopicSanitizeGuard {
    pub channel: Channel,
    pub actor: Actor,
    pub origin: Origin,
    pub membership: Option<Membership>,
    pub archived: bool,
}

/// Requested target and edits. Omitted fields stay unchanged. An empty
/// string explicitly clears a topic or purpose. Keep text out of Debug.
pub struct Patch<'a> {
    pub channel: Channel,
    pub name: Option<&'a str>,
    pub topic: Option<&'a str>,
    pub purpose: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Field {
    Name,
    Topic,
    Purpose,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Archived,
    EmptyPatch,
    TooLong(Field),
    Invalid(Field),
}

impl ChannelTopicSanitizeGuard {
    fn require_direct_user(&self) -> Result<(), Denial> {
        if self.origin != Origin::DirectUser || self.actor.guest || self.actor.user_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Only a writable moderator of this exact channel may learn its archive
    /// state or receive field diagnostics, including for clears and retries.
    pub fn validate(&self, patch: Patch<'_>) -> Result<(), Denial> {
        self.require_direct_user()?;
        let member = self.membership.ok_or(Denial::Forbidden)?;
        if self.channel.tenant_id <= 0
            || self.channel.channel_id <= 0
            || patch.channel != self.channel
            || self.actor.tenant_id != self.channel.tenant_id
            || member.channel != self.channel
            || member.user_id != self.actor.user_id
            || member.role != Role::Moderator
            || !member.can_post
        {
            return Err(Denial::Forbidden);
        }
        if self.archived {
            return Err(Denial::Archived);
        }
        if patch.name.is_none() && patch.topic.is_none() && patch.purpose.is_none() {
            return Err(Denial::EmptyPatch);
        }
        if let Some(name) = patch.name {
            Field::Name.validate(name)?;
        }
        if let Some(topic) = patch.topic {
            Field::Topic.validate(topic)?;
        }
        if let Some(purpose) = patch.purpose {
            Field::Purpose.validate(purpose)?;
        }
        Ok(())
    }
}

impl Field {
    fn validate(self, text: &str) -> Result<(), Denial> {
        let limit = match self {
            Self::Name => MAX_NAME_BYTES,
            Self::Topic => MAX_TOPIC_BYTES,
            Self::Purpose => MAX_PURPOSE_BYTES,
        };
        if text.len() > limit {
            return Err(Denial::TooLong(self));
        }
        if text.is_empty() && self != Self::Name {
            return Ok(());
        }
        // Inspect the original text so trimming cannot hide edge controls.
        let mut visible = false;
        for c in text.chars() {
            if self == Self::Purpose && matches!(c, '\n' | '\t') {
                continue;
            }
            if c.is_control() || invisible(c) {
                return Err(Denial::Invalid(self));
            }
            visible |= !c.is_whitespace();
        }
        if !visible {
            return Err(Denial::Invalid(self));
        }
        Ok(())
    }
}

// Directional and formatting controls, line/paragraph separators, blank
// fillers and default-ignorable ranges, including plane-14 tags and selectors.
fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: Channel = Channel {
        tenant_id: 1,
        channel_id: 2,
    };
    const ACTOR: Actor = Actor {
        tenant_id: CHANNEL.tenant_id,
        user_id: 3,
        guest: false,
    };
    const MODERATOR: Membership = Membership {
        channel: CHANNEL,
        user_id: ACTOR.user_id,
        role: Role::Moderator,
        can_post: true,
    };
    const LIVE: ChannelTopicSanitizeGuard = ChannelTopicSanitizeGuard {
        channel: CHANNEL,
        actor: ACTOR,
        origin: Origin::DirectUser,
        membership: Some(MODERATOR),
        archived: false,
    };
    const EMPTY: Patch<'static> = Patch {
        channel: CHANNEL,
        name: None,
        topic: None,
        purpose: None,
    };
    const EDIT: Patch<'static> = Patch {
        name: Some("開発 🚀"),
        topic: Some("أخبار الفريق"),
        purpose: Some("Release notes\n\tRésumé"),
        ..EMPTY
    };

    fn single(field: Field, text: &str) -> Patch<'_> {
        let mut patch = EMPTY;
        match field {
            Field::Name => patch.name = Some(text),
            Field::Topic => patch.topic = Some(text),
            Field::Purpose => patch.purpose = Some(text),
        }
        patch
    }

    #[test]
    fn accepts_partial_and_combined_edits_and_explicit_clears() {
        assert_eq!(LIVE.validate(EDIT), Ok(()));
        assert_eq!(LIVE.validate(EMPTY), Err(Denial::EmptyPatch));
        for field in [Field::Topic, Field::Purpose] {
            assert_eq!(LIVE.validate(single(field, "")), Ok(()));
        }
        assert_eq!(
            LIVE.validate(single(Field::Name, "")),
            Err(Denial::Invalid(Field::Name))
        );
        for field in [Field::Name, Field::Topic, Field::Purpose] {
            assert_eq!(
                LIVE.validate(single(field, " \u{a0}\u{3000}")),
                Err(Denial::Invalid(field))
            );
        }
        assert_eq!(
            LIVE.validate(Patch {
                purpose: Some("\t \n"),
                ..EDIT
            }),
            Err(Denial::Invalid(Field::Purpose))
        );
    }

    #[test]
    fn request_snapshot_and_grant_must_agree_on_both_ids() {
        for other in [
            Channel {
                tenant_id: 4,
                ..CHANNEL
            },
            Channel {
                channel_id: 4,
                ..CHANNEL
            },
        ] {
            let foreign = Membership {
                channel: other,
                ..MODERATOR
            };
            let guard = ChannelTopicSanitizeGuard {
                archived: true,
                ..LIVE
            };
            assert_eq!(
                guard.validate(Patch {
                    channel: other,
                    ..EDIT
                }),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                ChannelTopicSanitizeGuard {
                    membership: Some(foreign),
                    ..guard
                }
                .validate(EDIT),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                ChannelTopicSanitizeGuard {
                    channel: other,
                    ..guard
                }
                .validate(EDIT),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn matching_nonpositive_ids_still_fail_closed() {
        for id in [0, -1] {
            for (tenant_id, channel_id, user_id) in [(id, 2, 3), (1, id, 3), (1, 2, id)] {
                let channel = Channel {
                    tenant_id,
                    channel_id,
                };
                let guard = ChannelTopicSanitizeGuard {
                    channel,
                    actor: Actor {
                        tenant_id,
                        user_id,
                        ..ACTOR
                    },
                    membership: Some(Membership {
                        channel,
                        user_id,
                        ..MODERATOR
                    }),
                    ..LIVE
                };
                assert_eq!(
                    guard.validate(Patch { channel, ..EDIT }),
                    Err(Denial::Forbidden)
                );
            }
        }
    }

    #[test]
    fn authorization_precedes_archive_and_field_diagnostics() {
        const BAD: Patch<'static> = Patch {
            name: Some("\0"),
            ..EMPTY
        };
        let archived = ChannelTopicSanitizeGuard {
            archived: true,
            ..LIVE
        };
        for guard in [LIVE, archived] {
            for actor in [
                Actor {
                    guest: true,
                    ..ACTOR
                },
                Actor {
                    tenant_id: 4,
                    ..ACTOR
                },
                Actor {
                    user_id: 4,
                    ..ACTOR
                },
            ] {
                let denied = ChannelTopicSanitizeGuard { actor, ..guard };
                assert_eq!(denied.validate(BAD), Err(Denial::Forbidden));
                assert_eq!(denied.validate(EDIT), Err(Denial::Forbidden));
            }
            for origin in [Origin::Impersonation, Origin::Agent] {
                let denied = ChannelTopicSanitizeGuard { origin, ..guard };
                assert_eq!(denied.validate(EMPTY), Err(Denial::Forbidden));
                assert_eq!(denied.validate(EDIT), Err(Denial::Forbidden));
            }
            for membership in [
                None,
                Some(Membership {
                    role: Role::Member,
                    ..MODERATOR
                }),
                Some(Membership {
                    can_post: false,
                    ..MODERATOR
                }),
            ] {
                let denied = ChannelTopicSanitizeGuard {
                    membership,
                    ..guard
                };
                assert_eq!(denied.validate(BAD), Err(Denial::Forbidden));
                assert_eq!(denied.validate(EDIT), Err(Denial::Forbidden));
            }
        }
        for patch in [EDIT, EMPTY, BAD, single(Field::Topic, "")] {
            assert_eq!(archived.validate(patch), Err(Denial::Archived));
        }
    }

    #[test]
    fn limits_count_raw_utf8_bytes_including_padding() {
        for (field, limit) in [
            (Field::Name, MAX_NAME_BYTES),
            (Field::Topic, MAX_TOPIC_BYTES),
            (Field::Purpose, MAX_PURPOSE_BYTES),
        ] {
            let mut text = "a".repeat(limit - 'é'.len_utf8());
            text.push('é');
            assert_eq!(text.len(), limit);
            assert_eq!(LIVE.validate(single(field, &text)), Ok(()));
            text.push(' ');
            assert_eq!(
                LIVE.validate(single(field, &text)),
                Err(Denial::TooLong(field))
            );
        }
    }

    #[test]
    fn only_purpose_allows_lf_and_tab_and_no_field_allows_cr() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}') {
            let text = format!("a{c}b");
            for field in [Field::Name, Field::Topic, Field::Purpose] {
                let expected = if field == Field::Purpose && matches!(c, '\n' | '\t') {
                    Ok(())
                } else {
                    Err(Denial::Invalid(field))
                };
                assert_eq!(LIVE.validate(single(field, &text)), expected);
            }
        }
    }

    #[test]
    fn rejects_invisibles_bidi_and_tags_even_at_edges() {
        let hidden = "\u{ad}\u{34f}\u{61c}\u{180e}\u{feff}\u{2060}\u{3164}\u{115f}";
        for c in hidden
            .chars()
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2066}'..='\u{206f}')
            .chain('\u{e0000}'..='\u{e007f}')
        {
            for text in [format!("{c}a"), format!("a{c}b"), format!("a{c}")] {
                for field in [Field::Name, Field::Topic, Field::Purpose] {
                    assert_eq!(
                        LIVE.validate(single(field, &text)),
                        Err(Denial::Invalid(field))
                    );
                }
            }
        }
    }

    #[test]
    fn diagnostics_never_echo_any_patch_content() {
        let result = LIVE.validate(Patch {
            name: Some("private name"),
            topic: Some("private topic\u{202e}"),
            purpose: Some("private purpose"),
            ..EMPTY
        });
        assert_eq!(format!("{result:?}"), "Err(Invalid(Topic))");
    }
}
