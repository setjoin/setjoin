//! Per-viewer burn instructions for one Meet playback or download.
//! The caller supplies current, trusted facts and rechecks them at delivery.
//! Burn the entire mark into the requested rendition. If it cannot be rendered
//! visibly, withhold the media. Never fall back to the original recording.
#![forbid(unsafe_code)]

use crate::transcript_retention_plan::LegalHold;
use setjoin_contracts::ids::{ActorId, RecordingId};

pub const MAX_TEMPLATE_BYTES: usize = 512;
pub const MAX_VIEWER_NAME_BYTES: usize = 128;
pub const MAX_XML_BYTES: usize = 1024;
pub const MIN_OPACITY: f32 = 0.1;

/// Coordinates are fractions of the space remaining after fitting the mark.
/// Zero aligns the left/top edges and one aligns the right/bottom edges.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Placement {
    pub opacity: f32,
    pub x: f32,
    pub y: f32,
}

#[derive(Clone, Copy)]
pub struct TenantPolicy<'a> {
    pub tenant_id: i64,
    pub allow_playback: bool,
    pub allow_download: bool,
    /// Requires {viewer_id}. Also accepts {viewer_name}, {recording_id}
    /// and {timestamp} (Unix seconds). All braces delimit placeholders.
    pub template: &'a str,
    pub placement: Placement,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub recording: RecordingId,
    pub viewer: ActorId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadDlp {
    Unknown,
    Block,
    Allow,
}

/// Resolved for the exact recording and principal under current grants.
#[derive(Clone, Copy)]
pub struct RecordingAccess {
    pub scope: Scope,
    /// Includes retention, consent and any holds restricting playback.
    pub may_play: bool,
    pub may_download: bool,
    pub hold: LegalHold,
    pub download_dlp: DownloadDlp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Playback,
    Download,
}

/// Bind the requested recording to the authenticated tenant and actor.
/// Name and time come from the directory and server clock.
#[derive(Clone, Copy)]
pub struct BurnRequest<'a> {
    pub scope: Scope,
    pub operation: Operation,
    pub viewer_name: Option<&'a str>,
    pub now_secs: i64,
}

/// Safe diagnostic categories. Keep identities, template text and rendered
/// output out of diagnostics, including on malformed input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    InvalidScope,
    PlaybackDenied,
    DownloadDenied,
    HoldNotClear,
    DlpNotAllowed,
    InvalidPlacement,
    InvalidTimestamp,
    InvalidViewerName,
    InvalidTemplate,
    MissingViewerId,
    UnsafeText,
    OutputTooLong,
}

#[must_use = "burn this mark before releasing the requested rendition"]
pub struct Watermark {
    xml_text: String,
    placement: Placement,
}

impl Watermark {
    /// Sensitive, escaped XML character data for the renderer only.
    pub fn xml_text(&self) -> &str {
        &self.xml_text
    }

    pub fn placement(&self) -> Placement {
        self.placement
    }
}

/// Success applies only to this operation. A download additionally requires
/// affirmative clearance from both hold and DLP checks.
pub fn evaluate_watermark_burn_policy(
    policy: TenantPolicy<'_>,
    access: RecordingAccess,
    request: BurnRequest<'_>,
) -> Result<Watermark, PolicyError> {
    if policy.tenant_id <= 0
        || policy.tenant_id != request.scope.tenant_id
        || access.scope != request.scope
    {
        return Err(PolicyError::InvalidScope);
    }
    if !policy.allow_playback || !access.may_play {
        return Err(PolicyError::PlaybackDenied);
    }
    match request.operation {
        Operation::Download if !policy.allow_download || !access.may_download => {
            return Err(PolicyError::DownloadDenied);
        }
        Operation::Download if access.hold != LegalHold::Clear => {
            return Err(PolicyError::HoldNotClear);
        }
        Operation::Download if access.download_dlp != DownloadDlp::Allow => {
            return Err(PolicyError::DlpNotAllowed);
        }
        Operation::Playback | Operation::Download => {}
    }

    let Placement { opacity, x, y } = policy.placement;
    // Closed ranges also exclude NaN and both infinities.
    if !(MIN_OPACITY..=1.0).contains(&opacity)
        || !(0.0..=1.0).contains(&x)
        || !(0.0..=1.0).contains(&y)
    {
        return Err(PolicyError::InvalidPlacement);
    }
    if request.now_secs < 0 {
        return Err(PolicyError::InvalidTimestamp);
    }
    if let Some(name) = request.viewer_name {
        if name.len() > MAX_VIEWER_NAME_BYTES || name.trim().is_empty() {
            return Err(PolicyError::InvalidViewerName);
        }
        validate_text(name)?;
    }
    Ok(Watermark {
        xml_text: render(policy.template, request)?,
        // After range validation, abs only changes negative zero.
        placement: Placement {
            opacity,
            x: x.abs(),
            y: y.abs(),
        },
    })
}

fn validate_text(text: &str) -> Result<(), PolicyError> {
    // Reject line breaks, invisible direction/format controls and invalid
    // XML scalars instead of silently changing the viewer's identity.
    if text.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}')
    }) {
        return Err(PolicyError::UnsafeText);
    }
    Ok(())
}

fn append_xml(out: &mut String, text: &str) -> Result<(), PolicyError> {
    for c in text.chars() {
        let mut bytes = [0; 4];
        let escaped = match c {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&apos;",
            _ => c.encode_utf8(&mut bytes),
        };
        if out
            .len()
            .checked_add(escaped.len())
            .is_none_or(|n| n > MAX_XML_BYTES)
        {
            return Err(PolicyError::OutputTooLong);
        }
        out.push_str(escaped);
    }
    Ok(())
}

fn render(template: &str, request: BurnRequest<'_>) -> Result<String, PolicyError> {
    if template.len() > MAX_TEMPLATE_BYTES || template.trim().is_empty() {
        return Err(PolicyError::InvalidTemplate);
    }
    validate_text(template)?;
    let mut out = String::with_capacity(MAX_XML_BYTES);
    let mut has_viewer_id = false;
    // Parse only the original template. Braces in a value stay literal.
    let mut parts = template.split('{');
    let prefix = parts.next().ok_or(PolicyError::InvalidTemplate)?;
    if prefix.contains('}') {
        return Err(PolicyError::InvalidTemplate);
    }
    append_xml(&mut out, prefix)?;
    for part in parts {
        let (key, literal) = part.split_once('}').ok_or(PolicyError::InvalidTemplate)?;
        if literal.contains('}') {
            return Err(PolicyError::InvalidTemplate);
        }
        match key {
            "viewer_id" => {
                has_viewer_id = true;
                append_xml(&mut out, &request.scope.viewer.decimal())?;
            }
            "viewer_name" => {
                let name = request.viewer_name.ok_or(PolicyError::InvalidViewerName)?;
                append_xml(&mut out, name)?;
            }
            "recording_id" => append_xml(&mut out, &request.scope.recording.decimal())?,
            "timestamp" => append_xml(&mut out, &request.now_secs.to_string())?,
            _ => return Err(PolicyError::InvalidTemplate),
        }
        append_xml(&mut out, literal)?;
    }
    if !has_viewer_id {
        return Err(PolicyError::MissingViewerId);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Operation::{Download, Playback};
    use PolicyError::*;

    const POLICY: TenantPolicy<'static> = TenantPolicy {
        tenant_id: 1,
        allow_playback: true,
        allow_download: true,
        template: "{viewer_id} {viewer_name} / {recording_id} @ {timestamp}",
        placement: Placement {
            opacity: 0.5,
            x: 0.0,
            y: 1.0,
        },
    };

    fn fixture(operation: Operation) -> (RecordingAccess, BurnRequest<'static>) {
        let scope = Scope {
            tenant_id: POLICY.tenant_id,
            recording: RecordingId::new(42).unwrap(),
            viewer: ActorId::new(123).unwrap(),
        };
        let access = RecordingAccess {
            scope,
            may_play: true,
            may_download: true,
            hold: LegalHold::Clear,
            download_dlp: DownloadDlp::Allow,
        };
        let request = BurnRequest {
            scope,
            operation,
            viewer_name: Some("Casey"),
            now_secs: 1000,
        };
        (access, request)
    }

    fn render_for(template: &str, name: Option<&str>) -> Result<Watermark, PolicyError> {
        let (access, request) = fixture(Playback);
        evaluate_watermark_burn_policy(
            TenantPolicy { template, ..POLICY },
            access,
            BurnRequest {
                viewer_name: name,
                ..request
            },
        )
    }

    #[test]
    fn personalizes_both_renditions_and_never_reparses_values() -> Result<(), PolicyError> {
        for operation in [Playback, Download] {
            let (mut access, mut request) = fixture(operation);
            let mark = evaluate_watermark_burn_policy(POLICY, access, request)?;
            assert_eq!(mark.xml_text(), "123 Casey / 42 @ 1000");
            assert_eq!(mark.placement(), POLICY.placement);
            request.scope.viewer = ActorId::new(456).unwrap();
            access.scope = request.scope;
            let other = evaluate_watermark_burn_policy(POLICY, access, request)?;
            assert_eq!(other.xml_text(), "456 Casey / 42 @ 1000");
        }
        let mark = render_for(
            "<&>\"'{viewer_id}{viewer_name}",
            Some("李<&>\"'{timestamp}"),
        )?;
        assert_eq!(
            mark.xml_text(),
            "&lt;&amp;&gt;&quot;&apos;123李&lt;&amp;&gt;&quot;&apos;{timestamp}"
        );
        assert_eq!(render_for("{viewer_id}", None)?.xml_text(), "123");
        Ok(())
    }

    #[test]
    fn requires_matching_positive_tenant_and_exact_grant() {
        let (access, request) = fixture(Download);
        let scope = request.scope;
        for other in [
            Scope {
                tenant_id: 2,
                ..scope
            },
            Scope {
                viewer: ActorId::new(7).unwrap(),
                ..scope
            },
            Scope {
                recording: RecordingId::new(7).unwrap(),
                ..scope
            },
        ] {
            let wrong_grant = RecordingAccess {
                scope: other,
                ..access
            };
            assert_eq!(
                evaluate_watermark_burn_policy(POLICY, wrong_grant, request).err(),
                Some(InvalidScope)
            );
        }
        for (tenant_id, policy_tenant) in [(-1, -1), (0, 0), (2, 1)] {
            let scope = Scope { tenant_id, ..scope };
            let policy = TenantPolicy {
                tenant_id: policy_tenant,
                ..POLICY
            };
            let access = RecordingAccess { scope, ..access };
            let request = BurnRequest { scope, ..request };
            assert_eq!(
                evaluate_watermark_burn_policy(policy, access, request).err(),
                Some(InvalidScope)
            );
        }
    }

    #[test]
    fn playback_denial_always_vetoes_download() {
        for operation in [Playback, Download] {
            let (access, request) = fixture(operation);
            let disabled = TenantPolicy {
                allow_playback: false,
                ..POLICY
            };
            let revoked = RecordingAccess {
                may_play: false,
                ..access
            };
            for (policy, grant) in [(disabled, access), (POLICY, revoked)] {
                assert_eq!(
                    evaluate_watermark_burn_policy(policy, grant, request).err(),
                    Some(PlaybackDenied)
                );
            }
        }
    }

    #[test]
    fn download_vetoes_are_independent_of_an_existing_playback_grant() {
        let (access, request) = fixture(Download);
        let check = |policy, grant, denial| {
            assert_eq!(
                evaluate_watermark_burn_policy(policy, grant, request).err(),
                Some(denial)
            );
            let play = BurnRequest {
                operation: Playback,
                ..request
            };
            assert!(evaluate_watermark_burn_policy(policy, grant, play).is_ok());
        };
        check(
            TenantPolicy {
                allow_download: false,
                ..POLICY
            },
            access,
            DownloadDenied,
        );
        check(
            POLICY,
            RecordingAccess {
                may_download: false,
                ..access
            },
            DownloadDenied,
        );
        for hold in [LegalHold::Active, LegalHold::Unknown] {
            check(POLICY, RecordingAccess { hold, ..access }, HoldNotClear);
        }
        for download_dlp in [DownloadDlp::Block, DownloadDlp::Unknown] {
            check(
                POLICY,
                RecordingAccess {
                    download_dlp,
                    ..access
                },
                DlpNotAllowed,
            );
        }
    }

    #[test]
    fn rejects_static_unknown_nested_and_unbalanced_templates() {
        for template in [
            "",
            " ",
            "{viewer_id}{email}",
            "{Viewer_id}",
            "{viewer_id }",
            "{}",
            "{{viewer_id}}",
            "{viewer{id}}",
            "{viewer_id}{",
            "}{viewer_id}",
            "{viewer_id}}",
        ] {
            assert_eq!(render_for(template, None).err(), Some(InvalidTemplate));
        }
        for template in ["Confidential", "{timestamp}{recording_id}", "{viewer_name}"] {
            assert_eq!(
                render_for(template, Some("{viewer_id}")).err(),
                Some(MissingViewerId)
            );
        }
        for name in [None, Some(""), Some("  ")] {
            assert_eq!(
                render_for(POLICY.template, name).err(),
                Some(InvalidViewerName)
            );
        }
        let (access, mut request) = fixture(Download);
        request.now_secs = -1;
        assert_eq!(
            evaluate_watermark_burn_policy(POLICY, access, request).err(),
            Some(InvalidTimestamp)
        );
        request.now_secs = 0;
        let empty = TenantPolicy {
            template: "",
            ..POLICY
        };
        assert_eq!(
            evaluate_watermark_burn_policy(empty, access, request).err(),
            Some(InvalidTemplate)
        );
    }

    #[test]
    fn unsafe_text_is_rejected_in_both_sources_without_echoing_pii() {
        for c in [
            '\0', '\r', '\n', '\t', '\u{85}', '\u{061c}', '\u{200e}', '\u{200f}', '\u{2028}',
            '\u{2029}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}', '\u{feff}', '\u{fffe}',
            '\u{ffff}',
        ] {
            let private = format!("private{c}{{viewer_id}}");
            for error in [
                render_for(&private, None).err(),
                render_for(POLICY.template, Some(&private)).err(),
            ] {
                assert_eq!(format!("{error:?}"), "Some(UnsafeText)");
            }
        }
    }

    #[test]
    fn checks_utf8_input_and_escaped_output_byte_limits() -> Result<(), PolicyError> {
        let token = "{viewer_id}";
        let template = format!("{token}{}", "a".repeat(MAX_TEMPLATE_BYTES - token.len()));
        assert!(render_for(&template, None).is_ok());
        assert_eq!(
            render_for(&format!("{template}a"), None).err(),
            Some(InvalidTemplate)
        );
        let name = "é".repeat(MAX_VIEWER_NAME_BYTES / 2);
        assert!(render_for(POLICY.template, Some(&name)).is_ok());
        assert_eq!(
            render_for(POLICY.template, Some(&format!("{name}a"))).err(),
            Some(InvalidViewerName)
        );

        // Two expansions of 102 ampersands plus a three-digit ID and one space.
        let name = "&".repeat(102);
        let repeated = "{viewer_id} {viewer_name}{viewer_name}";
        assert_eq!(
            render_for(repeated, Some(&name))?.xml_text().len(),
            MAX_XML_BYTES
        );
        assert_eq!(
            render_for(&format!("{repeated}x"), Some(&name)).err(),
            Some(OutputTooLong)
        );
        Ok(())
    }

    #[test]
    fn placement_canonicalizes_negative_zero() -> Result<(), PolicyError> {
        let (access, request) = fixture(Playback);
        let mut policy = POLICY;
        policy.placement.x = -0.0;
        policy.placement.y = -0.0;
        let placement = evaluate_watermark_burn_policy(policy, access, request)?.placement();
        assert_eq!(placement.x.to_bits(), 0);
        assert_eq!(placement.y.to_bits(), 0);
        assert_eq!(placement.opacity, POLICY.placement.opacity);
        Ok(())
    }

    #[test]
    fn placement_must_be_visible_finite_and_in_frame() {
        let (access, request) = fixture(Playback);
        let check = |opacity, x, y| {
            let placement = Placement { opacity, x, y };
            evaluate_watermark_burn_policy(
                TenantPolicy {
                    placement,
                    ..POLICY
                },
                access,
                request,
            )
            .err()
        };
        assert_eq!(check(MIN_OPACITY, 0.0, 1.0), None);
        assert_eq!(check(1.0, 1.0, 0.0), None);
        assert_eq!(check(0.0, 0.5, 0.5), Some(InvalidPlacement));
        assert_eq!(check(MIN_OPACITY / 2.0, 0.5, 0.5), Some(InvalidPlacement));
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.01, 1.01] {
            assert_eq!(check(bad, 0.5, 0.5), Some(InvalidPlacement));
            assert_eq!(check(0.5, bad, 0.5), Some(InvalidPlacement));
            assert_eq!(check(0.5, 0.5, bad), Some(InvalidPlacement));
        }
    }
}
