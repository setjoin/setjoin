# Recruitment and performance reviews

`RecruitmentAppraisal.svelte` renders the preview (#1983) only with `enabled={true}`.
The host supplies `scope`, `records` and an optional synchronous `onPreview` callback.
The preview has no route, storage, network calls or write authority.

## Privacy boundary

Under [ARCH-049](../../../../../../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md),
the server derives the tenant, active company and viewer from the authenticated
session and checks assignments in the single database through `CompanyTx`.
Send only authorized rows and feedback. Browser checks cannot protect data
already delivered to a client.

Each granted record belongs to one viewer and one assigned role. Company
capabilities must include that role. Holding additional roles does not widen
a record's audience. Private notes belong to their author.

| Assigned role | Other feedback visible | Stage changes |
| --- | --- | --- |
| Recruiter | Recruiters and hiring team | Advance one step or decline |
| Interviewer | Hiring team | None |
| Employee | Shared feedback on their own appraisal | Submit self-assessment |
| Manager | Managers and shared feedback on another employee's assigned appraisal | Complete manager review |

Stage changes require `changeStage`. New notes require `giveFeedback` and start
private. Hired, declined and completed records are read-only.

Replace revoked scope, records or notes immediately with `{ access: 'revoked' }`.
Increment the record revision when its contents or permissions change. Supply a
fresh snapshot on company or identity changes. The editor discards stale drafts
and keeps the current draft across language switches.

## Local proposal

`validateReview` rechecks the current projection. A successful check passes only
the record kind, ID, revision and proposed changes to `onPreview`. The component
never updates the supplied snapshot. Any future write requires independent
server authorization, revision checks and rollout approval.

`review.test.ts` covers projection and validation. `RecruitmentAppraisal.test.ts`
covers the DOM, language changes, draft lifetime, tombstones and zero requests.
All fixtures are synthetic.
