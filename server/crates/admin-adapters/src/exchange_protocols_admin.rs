//! Read-only protocol status and disable planning. The host owns live authorization,
//! atomic flag changes and audit persistence.
#![forbid(unsafe_code)]

use setjoin_http_adapters::exchange_protocol_router::ProtocolSurfaceFlags;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    Autodiscover,
    Ews,
    ActiveSync,
    MapiHttp,
    OabV4,
    DriveGit,
}

impl Surface {
    pub const ALL: [Self; 6] = [
        Self::Autodiscover,
        Self::Ews,
        Self::ActiveSync,
        Self::MapiHttp,
        Self::OabV4,
        Self::DriveGit,
    ];

    fn flag(self, flags: &mut ProtocolSurfaceFlags) -> &mut bool {
        match self {
            Self::Autodiscover => &mut flags.autodiscover,
            Self::Ews => &mut flags.ews,
            Self::ActiveSync => &mut flags.eas,
            Self::MapiHttp => &mut flags.mapi_http,
            Self::OabV4 => &mut flags.oab,
            Self::DriveGit => &mut flags.drive_git,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BackendHealth {
    #[default]
    Unavailable,
    Unhealthy,
    Healthy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posture {
    Disabled,
    BackendUnavailable,
    Unhealthy,
    Healthy,
}

/// Supply current health evidence for each admitted surface. Missing or stale
/// evidence must resolve to Unavailable. Disabled surfaces skip the lookup.
pub fn project_status(
    mut flags: ProtocolSurfaceFlags,
    health: impl Fn(Surface) -> BackendHealth,
) -> [(Surface, Posture); 6] {
    Surface::ALL.map(|surface| {
        let posture = if *surface.flag(&mut flags) {
            match health(surface) {
                BackendHealth::Unavailable => Posture::BackendUnavailable,
                BackendHealth::Unhealthy => Posture::Unhealthy,
                BackendHealth::Healthy => Posture::Healthy,
            }
        } else {
            Posture::Disabled
        };
        (surface, posture)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminAuthorization {
    Denied,
    Authorized,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisableError {
    Forbidden,
    MissingReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisablePlan<'a> {
    AlreadyDisabled,
    Disable {
        surface: Surface,
        audit_reason: &'a str,
        next_flags: ProtocolSurfaceFlags,
    },
}

/// Authorization must come from the host's verified admin context. Validate
/// against the current flags even on retries, independently of backend health.
pub fn validate_disable(
    mut flags: ProtocolSurfaceFlags,
    surface: Surface,
    authorization: AdminAuthorization,
    audit_reason: &str,
) -> Result<DisablePlan<'_>, DisableError> {
    if authorization != AdminAuthorization::Authorized {
        return Err(DisableError::Forbidden);
    }
    let audit_reason = audit_reason.trim();
    if audit_reason.is_empty() {
        return Err(DisableError::MissingReason);
    }
    let flag = surface.flag(&mut flags);
    if !*flag {
        return Ok(DisablePlan::AlreadyDisabled);
    }
    *flag = false;
    Ok(DisablePlan::Disable {
        surface,
        audit_reason,
        next_flags: flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use AdminAuthorization::{Authorized, Denied};
    use ProtocolSurfaceFlags as Flags;

    #[test]
    fn default_off_overrides_positive_health() {
        assert_eq!(
            project_status(Flags::default(), |_| BackendHealth::Healthy),
            Surface::ALL.map(|s| (s, Posture::Disabled))
        );
    }

    #[test]
    fn flags_alone_never_establish_health() {
        assert_eq!(
            project_status(Flags::ALL, |_| BackendHealth::default()),
            Surface::ALL.map(|s| (s, Posture::BackendUnavailable))
        );
    }

    #[test]
    fn partial_rollout_uses_only_the_matching_backend() {
        let flags = Flags {
            ews: true,
            eas: true,
            drive_git: true,
            ..Flags::default()
        };
        assert_eq!(
            project_status(flags, |s| match s {
                Surface::Ews => BackendHealth::Healthy,
                Surface::ActiveSync => BackendHealth::Unavailable,
                Surface::DriveGit => BackendHealth::Unhealthy,
                _ => unreachable!("disabled backend queried"),
            }),
            [
                (Surface::Autodiscover, Posture::Disabled),
                (Surface::Ews, Posture::Healthy),
                (Surface::ActiveSync, Posture::BackendUnavailable),
                (Surface::MapiHttp, Posture::Disabled),
                (Surface::OabV4, Posture::Disabled),
                (Surface::DriveGit, Posture::Unhealthy),
            ]
        );
    }

    #[test]
    fn authorization_and_reason_are_required_even_for_retries() {
        for flags in [Flags::default(), Flags::ALL] {
            for surface in Surface::ALL {
                for reason in ["maintenance", ""] {
                    assert_eq!(
                        validate_disable(flags, surface, Denied, reason),
                        Err(DisableError::Forbidden)
                    );
                }
                for reason in ["", " \t\n"] {
                    assert_eq!(
                        validate_disable(flags, surface, Authorized, reason),
                        Err(DisableError::MissingReason)
                    );
                }
            }
        }
    }

    #[test]
    fn disable_changes_only_the_target_and_retries_are_no_ops() {
        for (surface, expected) in [
            (
                Surface::Autodiscover,
                Flags {
                    autodiscover: false,
                    ..Flags::ALL
                },
            ),
            (
                Surface::Ews,
                Flags {
                    ews: false,
                    ..Flags::ALL
                },
            ),
            (
                Surface::ActiveSync,
                Flags {
                    eas: false,
                    ..Flags::ALL
                },
            ),
            (
                Surface::MapiHttp,
                Flags {
                    mapi_http: false,
                    ..Flags::ALL
                },
            ),
            (
                Surface::OabV4,
                Flags {
                    oab: false,
                    ..Flags::ALL
                },
            ),
            (
                Surface::DriveGit,
                Flags {
                    drive_git: false,
                    ..Flags::ALL
                },
            ),
        ] {
            assert_eq!(
                validate_disable(Flags::ALL, surface, Authorized, " maintenance "),
                Ok(DisablePlan::Disable {
                    surface,
                    audit_reason: "maintenance",
                    next_flags: expected,
                })
            );
            assert_eq!(
                validate_disable(expected, surface, Authorized, "maintenance"),
                Ok(DisablePlan::AlreadyDisabled)
            );
        }
    }
}
