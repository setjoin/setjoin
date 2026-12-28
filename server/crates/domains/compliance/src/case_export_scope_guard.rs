//! Stage B case export preflight (#1153, #1197). Resolve the live grant and the
//! immutable case pin independently of the proposed manifest. Recheck under the
//! same lock through use and on retries. The caller owns audit and verification
//! of the actual bytes. This check grants no playback, deletion or hold release.
#![forbid(unsafe_code)]

use crate::collab_case_hold::Case;
use crate::ediscovery_export_manifest::MAX_ITEMS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::fmt;

const MAX_TIME: i64 = 253_402_300_799;

/// One assigned custodian and one source owner. Advance the generation on
/// reassignment or a change to the case, selection or protection policy.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub case: Case,
    pub owner_id: ActorId,
    pub export_id: i64,
    pub generation: Generation,
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scope").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Stream {
    Recording = 1,
    Transcript = 2,
    ComplianceRecord = 3,
}

/// The reason for collection conveys no right to export.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Basis {
    CompletedSearch(i64),
    RetentionPolicy(i64),
    LegalHold(i64),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Artifact {
    pub scope: Scope,
    pub stream: Stream,
    pub artifact_id: i64,
    pub generation: Generation,
    pub basis: Basis,
    pub sha256: Digest,
}

impl fmt::Debug for Artifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Artifact")
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
}

/// Each stream is ordered by strictly increasing artifact ID. IDs are local
/// to a stream. Identical content across streams retains separate bindings.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Manifest<'a> {
    pub scope: Scope,
    pub recordings: &'a [Artifact],
    pub transcripts: &'a [Artifact],
    pub compliance_records: &'a [Artifact],
}

/// Current server authorization for the exact selection. Include a row only
/// after checking the corresponding search, retention or active hold binding
/// and independent export permission for that version and stream.
#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub approved: Manifest<'a>,
    pub session: Generation,
    pub case_active: bool,
    pub may_export: bool,
    pub valid_from: i64,
    pub expires_at: i64,
}

impl fmt::Debug for Grant<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grant").finish_non_exhaustive()
    }
}

/// Committed custody record from the case store, never from the delivery.
#[derive(Clone, Copy)]
pub struct Pin {
    pub scope: Scope,
    pub immutable: bool,
    pub manifest_sha256: Digest,
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pin").finish_non_exhaustive()
    }
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub recordings: usize,
    pub transcripts: usize,
    pub compliance_records: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

impl Manifest<'_> {
    fn summary(&self) -> Summary {
        Summary {
            recordings: self.recordings.len(),
            transcripts: self.transcripts.len(),
            compliance_records: self.compliance_records.len(),
        }
    }

    /// V1 encodes scope once, then each one-byte stream tag and count (even
    /// when empty). Rows bind ID, generation, one-byte basis tag, basis ID and
    /// raw SHA-256. All other integers occupy eight big-endian bytes.
    pub fn digest(&self) -> Result<Digest, Denied> {
        let scope = self.scope;
        let case = scope.case;
        let count = self
            .recordings
            .len()
            .checked_add(self.transcripts.len())
            .and_then(|n| n.checked_add(self.compliance_records.len()))
            .ok_or(Denied)?;
        if !(1..=MAX_ITEMS).contains(&count)
            || case.tenant_id <= 0
            || case.case_id <= 0
            || case.custodian_id <= 0
            || scope.export_id <= 0
            || scope.generation.0 == 0
        {
            return Err(Denied);
        }

        let mut hash = Sha256::new()
            .chain_update(b"setjoin/case-export/v1\0")
            .chain_update(case.tenant_id.to_be_bytes())
            .chain_update(case.case_id.to_be_bytes())
            .chain_update(case.custodian_id.to_be_bytes())
            .chain_update(scope.owner_id.get().to_be_bytes())
            .chain_update(scope.export_id.to_be_bytes())
            .chain_update(scope.generation.0.to_be_bytes());
        for (stream, rows) in [
            (Stream::Recording, self.recordings),
            (Stream::Transcript, self.transcripts),
            (Stream::ComplianceRecord, self.compliance_records),
        ] {
            hash.update([stream as u8]);
            hash.update((rows.len() as u64).to_be_bytes());
            let mut previous_id = 0;
            for row in rows {
                let (tag, basis_id) = match row.basis {
                    Basis::CompletedSearch(id) => (1_u8, id),
                    Basis::RetentionPolicy(id) => (2, id),
                    Basis::LegalHold(id) => (3, id),
                };
                if row.scope != scope
                    || row.stream != stream
                    || row.artifact_id <= previous_id
                    || row.generation.0 == 0
                    || basis_id <= 0
                    || row.sha256.0 == [0; 32]
                {
                    return Err(Denied);
                }
                previous_id = row.artifact_id;
                hash.update(row.artifact_id.to_be_bytes());
                hash.update(row.generation.0.to_be_bytes());
                hash.update([tag]);
                hash.update(basis_id.to_be_bytes());
                hash.update(row.sha256.0);
            }
        }
        Ok(Digest(hash.finalize().into()))
    }
}

impl fmt::Debug for Manifest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Manifest").field(&self.summary()).finish()
    }
}

struct Authority {
    tenant: Option<i64>,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    global_export: bool,
}

impl Authority {
    fn validate(
        &self,
        grant: Option<&Grant<'_>>,
        pin: Option<&Pin>,
        manifest: &Manifest<'_>,
        now: i64,
    ) -> Result<Summary, Denied> {
        let grant = grant.ok_or(Denied)?;
        let case = manifest.scope.case;
        if !self.direct
            || !self.global_export
            || self.tenant != Some(case.tenant_id)
            || self.user != self.admin
            || self.user.0.get() != case.custodian_id
            || self.user.1 != grant.session
            || grant.session.0 == 0
            || !grant.case_active
            || !grant.may_export
            || grant.valid_from < 0
            || grant.expires_at > MAX_TIME
            || !(grant.valid_from..grant.expires_at).contains(&now)
            || grant.approved.scope != manifest.scope
        {
            return Err(Denied);
        }

        let pin = pin.ok_or(Denied)?;
        if !pin.immutable || pin.scope != manifest.scope || pin.manifest_sha256.0 == [0; 32] {
            return Err(Denied);
        }
        let expected = CtOutput::<Sha256>::new(pin.manifest_sha256.0.into());
        let observed = CtOutput::<Sha256>::new(manifest.digest()?.0.into());
        if observed != expected || grant.approved != *manifest {
            return Err(Denied);
        }
        Ok(manifest.summary())
    }
}

/// Check a direct custodian with global eDiscovery export permission and a
/// current case grant. Times are UTC Unix seconds with exclusive expiry.
pub fn validate_case_export(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    grant: Option<&Grant<'_>>,
    pin: Option<&Pin>,
    manifest: &Manifest<'_>,
    now: i64,
) -> Result<Summary, Denied> {
    Authority {
        tenant: user.domain_id(),
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        global_export: admin.require_global_permission(&["mail.export"]).is_ok(),
    }
    .validate(grant, pin, manifest, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn authority() -> Authority {
        Authority {
            tenant: Some(1),
            user: (actor(3), Generation(7)),
            admin: (actor(3), Generation(7)),
            direct: true,
            global_export: true,
        }
    }

    fn scope() -> Scope {
        Scope {
            case: Case {
                tenant_id: 1,
                case_id: 2,
                custodian_id: 3,
            },
            owner_id: actor(4),
            export_id: 5,
            generation: Generation(6),
        }
    }

    fn rows() -> [Artifact; 3] {
        [
            (Stream::Recording, Basis::CompletedSearch(10)),
            (Stream::Transcript, Basis::RetentionPolicy(10)),
            (Stream::ComplianceRecord, Basis::LegalHold(10)),
        ]
        .map(|(stream, basis)| Artifact {
            scope: scope(),
            stream,
            artifact_id: 8,
            generation: Generation(9),
            basis,
            sha256: Digest([11; 32]),
        })
    }

    fn manifest(rows: &[Artifact; 3]) -> Manifest<'_> {
        Manifest {
            scope: scope(),
            recordings: &rows[..1],
            transcripts: &rows[1..2],
            compliance_records: &rows[2..],
        }
    }

    fn grant(approved: Manifest<'_>) -> Grant<'_> {
        Grant {
            approved,
            session: Generation(7),
            case_active: true,
            may_export: true,
            valid_from: 100,
            expires_at: 200,
        }
    }

    fn pin() -> Pin {
        // Independently encoded v1 vector with the same ID and content in all streams.
        Pin {
            scope: scope(),
            immutable: true,
            manifest_sha256: Digest::from_hex(
                "58dae88b115ae192397c7545d24a49e2c2c91acd18e741f37baf972be9a1faea",
            )
            .unwrap(),
        }
    }

    #[test]
    fn independent_pin_covers_all_three_streams_and_exclusive_expiry() {
        let items = rows();
        let m = manifest(&items);
        assert_eq!(m.digest(), Ok(pin().manifest_sha256));
        let check = |now| authority().validate(Some(&grant(m)), Some(&pin()), &m, now);
        let expected = Ok(Summary {
            recordings: 1,
            transcripts: 1,
            compliance_records: 1,
        });
        assert_eq!(check(100), expected);
        assert_eq!(check(199), expected);
        for now in [i64::MIN, -1, 99, 200, i64::MAX] {
            assert_eq!(check(now), Err(Denied));
        }
    }

    #[test]
    fn only_the_direct_current_custodian_can_export() {
        let items = rows();
        let m = manifest(&items);
        let invalid: [fn(&mut Authority); 8] = [
            |a| a.tenant = None,
            |a| a.tenant = Some(0),
            |a| a.tenant = Some(2),
            |a| a.direct = false,
            |a| a.global_export = false,
            |a| a.admin.0 = actor(4),
            |a| a.admin.1 = Generation(8),
            |a| {
                // The owner is not the custodian.
                a.user.0 = actor(4);
                a.admin = a.user;
            },
        ];
        for change in invalid {
            let mut a = authority();
            change(&mut a);
            assert_eq!(
                a.validate(Some(&grant(m)), Some(&pin()), &m, 100),
                Err(Denied)
            );
        }
        let mut a = authority();
        a.user.1 = Generation(0);
        a.admin = a.user;
        let mut g = grant(m);
        g.session = Generation(0);
        assert_eq!(a.validate(Some(&g), Some(&pin()), &m, 100), Err(Denied));
    }

    #[test]
    fn preservation_cannot_replace_a_current_export_grant() {
        let items = rows();
        let m = manifest(&items);
        let check = |g: Option<&Grant<'_>>| authority().validate(g, Some(&pin()), &m, 100);
        assert_eq!(check(None), Err(Denied));
        let invalid: [fn(&mut Grant<'_>); 6] = [
            |g| g.session = Generation(6),
            |g| g.may_export = false,
            |g| g.case_active = false,
            |g| g.valid_from = -1,
            |g| g.valid_from = 200,
            |g| g.expires_at = MAX_TIME + 1,
        ];
        for change in invalid {
            let mut g = grant(m);
            change(&mut g);
            assert_eq!(check(Some(&g)), Err(Denied));
        }
    }

    #[test]
    fn missing_mutable_zero_or_altered_pin_fails_closed() {
        let items = rows();
        let m = manifest(&items);
        let check = |p: Option<&Pin>| authority().validate(Some(&grant(m)), p, &m, 100);
        assert_eq!(check(None), Err(Denied));
        let mut altered = pin();
        altered.manifest_sha256.0[31] ^= 1;
        for p in [
            altered,
            Pin {
                immutable: false,
                ..pin()
            },
            Pin {
                manifest_sha256: Digest([0; 32]),
                ..pin()
            },
        ] {
            assert_eq!(check(Some(&p)), Err(Denied));
        }
    }

    #[test]
    fn each_scope_field_is_checked_on_every_source_and_bound_by_the_pin() {
        let items = rows();
        let m = manifest(&items);
        let changes: [fn(&mut Scope); 6] = [
            |s| s.case.tenant_id += 1,
            |s| s.case.case_id += 1,
            |s| s.case.custodian_id += 1,
            |s| s.owner_id = actor(5),
            |s| s.export_id += 1,
            |s| s.generation.0 += 1,
        ];
        for change in changes {
            let mut other = scope();
            change(&mut other);
            let p = Pin {
                scope: other,
                ..pin()
            };
            assert_eq!(
                authority().validate(Some(&grant(m)), Some(&p), &m, 100),
                Err(Denied)
            );
            let mut changed = items;
            for row in &mut changed {
                row.scope = other;
            }
            let foreign = Manifest {
                scope: other,
                ..manifest(&changed)
            };
            assert_ne!(foreign.digest().unwrap(), pin().manifest_sha256);
            assert_eq!(
                authority().validate(Some(&grant(foreign)), Some(&pin()), &m, 100),
                Err(Denied)
            );
            for i in 0..3 {
                let mut mixed = items;
                mixed[i].scope = other;
                assert_eq!(manifest(&mixed).digest(), Err(Denied));
            }
        }
    }

    #[test]
    fn exact_selection_must_match_both_live_grant_and_original_pin() {
        let items = rows();
        let original = manifest(&items);
        for i in 0..3 {
            let row = items[i];
            for replacement in [
                Artifact {
                    artifact_id: 9,
                    ..row
                },
                Artifact {
                    generation: Generation(10),
                    ..row
                },
                Artifact {
                    basis: Basis::LegalHold(11),
                    ..row
                },
                Artifact {
                    sha256: Digest([12; 32]),
                    ..row
                },
            ] {
                let mut altered = items;
                altered[i] = replacement;
                let m = manifest(&altered);
                let rewritten = Pin {
                    manifest_sha256: m.digest().unwrap(),
                    ..pin()
                };
                assert_eq!(
                    authority().validate(Some(&grant(m)), Some(&pin()), &m, 100),
                    Err(Denied)
                );
                assert_eq!(
                    authority().validate(Some(&grant(original)), Some(&rewritten), &m, 100),
                    Err(Denied)
                );
            }
        }
    }

    #[test]
    fn no_stream_can_stand_in_for_another_even_with_identical_content() {
        let items = rows();
        let m = manifest(&items);
        for (i, j) in [(0, 1), (1, 2), (2, 0)] {
            let mut swapped = items;
            swapped.swap(i, j);
            assert_eq!(manifest(&swapped).digest(), Err(Denied));
        }
        let one = Manifest {
            transcripts: &[],
            compliance_records: &[],
            ..m
        };
        let p = Pin {
            manifest_sha256: one.digest().unwrap(),
            ..pin()
        };
        assert_eq!(
            authority().validate(Some(&grant(one)), Some(&p), &one, 100),
            Ok(Summary {
                recordings: 1,
                transcripts: 0,
                compliance_records: 0
            })
        );
        assert_eq!(
            authority().validate(Some(&grant(one)), Some(&pin()), &m, 100),
            Err(Denied)
        );
        assert_eq!(
            authority().validate(Some(&grant(one)), Some(&pin()), &one, 100),
            Err(Denied)
        );
        let mut changed = items;
        changed[0].stream = Stream::Transcript;
        let moved = Manifest {
            recordings: &[],
            transcripts: &changed[..1],
            ..one
        };
        assert_ne!(one.digest().unwrap(), moved.digest().unwrap());

        changed[0] = Artifact {
            basis: Basis::LegalHold(10),
            ..items[0]
        };
        let rebased = Manifest {
            recordings: &changed[..1],
            ..one
        };
        assert_ne!(one.digest().unwrap(), rebased.digest().unwrap());
    }

    #[test]
    fn reject_invalid_ids_even_when_all_scopes_agree() {
        for id in [i64::MIN, -1, 0] {
            let mut scopes = [scope(); 5];
            scopes[0].case.tenant_id = id;
            scopes[1].case.case_id = id;
            scopes[2].case.custodian_id = id;
            scopes[3].export_id = id;
            scopes[4].generation = Generation(0);
            for invalid in scopes {
                let items = rows().map(|row| Artifact {
                    scope: invalid,
                    ..row
                });
                let m = Manifest {
                    scope: invalid,
                    ..manifest(&items)
                };
                assert_eq!(m.digest(), Err(Denied));
            }
            let mut artifacts = [rows()[2]; 6];
            artifacts[0].artifact_id = id;
            artifacts[1].basis = Basis::CompletedSearch(id);
            artifacts[2].basis = Basis::RetentionPolicy(id);
            artifacts[3].basis = Basis::LegalHold(id);
            artifacts[4].generation = Generation(0);
            artifacts[5].sha256 = Digest([0; 32]);
            for invalid in artifacts {
                let mut items = rows();
                items[2] = invalid;
                assert_eq!(manifest(&items).digest(), Err(Denied));
            }
        }
    }

    #[test]
    fn selection_limit_is_shared_and_duplicates_or_reordering_are_never_repaired() {
        let items = rows();
        let digest = |recordings: &[Artifact], transcripts: &[Artifact]| {
            Manifest {
                scope: scope(),
                recordings,
                transcripts,
                compliance_records: &[],
            }
            .digest()
        };
        assert_eq!(digest(&[], &[]), Err(Denied));
        let mut batch: Vec<_> = (1..=MAX_ITEMS as i64)
            .map(|artifact_id| Artifact {
                artifact_id,
                ..items[0]
            })
            .collect();
        assert!(digest(&batch, &[]).is_ok());
        assert_eq!(digest(&batch, &items[1..2]), Err(Denied));
        batch.swap(0, 1);
        assert_eq!(digest(&batch, &[]), Err(Denied));
        batch[1] = batch[0];
        assert_eq!(digest(&batch, &[]), Err(Denied));
        batch[0].artifact_id = 1;
        batch[MAX_ITEMS - 1].artifact_id = i64::MAX;
        assert!(digest(&batch, &[]).is_ok());
    }

    #[test]
    fn diagnostics_show_only_categories_and_counts() {
        let items = rows();
        assert_eq!(format!("{:?}", scope()), "Scope { .. }");
        assert_eq!(format!("{:?}", pin()), "Pin { .. }");
        assert_eq!(format!("{:?}", grant(manifest(&items))), "Grant { .. }");
        assert_eq!(
            format!("{:?}", items[0]),
            "Artifact { stream: Recording, .. }"
        );
        assert_eq!(
            format!("{:?}", manifest(&items)),
            "Manifest(Summary { recordings: 1, transcripts: 1, compliance_records: 1 })"
        );
    }
}
