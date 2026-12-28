//! PdfSet Phase B (#1521) host policy for offline qualification.
//! Apply the header to the isolated worker response. Supply a precompiled
//! module and document bytes over a version-specific channel.
#![forbid(unsafe_code)]

use crate::pdf_wasm_viewport::{
    parity::{self, Corpus, Verdict},
    ApprovedBuild, Budget, Document, Error, Viewport, ViewportFlag, MAX_MEMORY_PAGES,
    MAX_TIMEOUT_MS,
};

// Keep aligned with the private per-tile ceiling in pdf_wasm_viewport::parity.
const MAX_TOLERANCE_PPM: u32 = 1_000;
const WORKER_CSP: &str = "default-src 'none'; connect-src 'none'; script-src 'none'; \
    worker-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Deployment settings. Only an explicit per-open flag can opt into qualification.
#[derive(Clone, Copy, Debug)]
pub struct HostConfig<'a> {
    pub default_enabled: bool,
    pub budget: Budget,
    pub allow_network: bool,
    pub worker_csp: &'a str,
    pub tolerance_ppm: u32,
}

impl Default for HostConfig<'_> {
    fn default() -> Self {
        Self {
            default_enabled: false,
            budget: Budget {
                memory_pages: MAX_MEMORY_PAGES,
                timeout_ms: MAX_TIMEOUT_MS,
            },
            allow_network: false,
            worker_csp: WORKER_CSP,
            tolerance_ppm: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    MustDefaultOff,
    MemoryPages,
    Timeout,
    NetworkEgress,
    ContentSecurityPolicy,
    CorpusTolerance,
}

/// Only validated limits survive. Never forward a configurable header verbatim.
#[derive(Debug)]
pub struct HostPolicy {
    budget: Budget,
    tolerance_ppm: u32,
}

impl HostConfig<'_> {
    pub fn validate(self) -> Result<HostPolicy, PolicyError> {
        if self.default_enabled {
            return Err(PolicyError::MustDefaultOff);
        }
        if !(1..=MAX_MEMORY_PAGES).contains(&self.budget.memory_pages) {
            return Err(PolicyError::MemoryPages);
        }
        if !(1..=MAX_TIMEOUT_MS).contains(&self.budget.timeout_ms) {
            return Err(PolicyError::Timeout);
        }
        if self.allow_network {
            return Err(PolicyError::NetworkEgress);
        }
        if self.worker_csp != WORKER_CSP {
            return Err(PolicyError::ContentSecurityPolicy);
        }
        if self.tolerance_ppm > MAX_TOLERANCE_PPM {
            return Err(PolicyError::CorpusTolerance);
        }
        Ok(HostPolicy {
            budget: self.budget,
            tolerance_ppm: self.tolerance_ppm,
        })
    }
}

impl HostPolicy {
    pub fn csp_header(&self) -> (&'static str, &'static str) {
        ("Content-Security-Policy", WORKER_CSP)
    }

    /// Cap linear memory before instantiation and terminate at this deadline.
    pub fn budget(&self) -> Budget {
        self.budget
    }

    /// Pass the original P01 outcome and version protections through unchanged.
    pub fn open<'a>(
        &self,
        flag: ViewportFlag,
        build: ApprovedBuild,
        document: Document<'a>,
    ) -> Result<Viewport<'a>, Error> {
        Viewport::open(flag, build, document, self.budget)
    }

    pub fn evaluate(&self, corpus: &Corpus<'_>) -> Verdict {
        parity::evaluate(corpus, self.tolerance_ppm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdf_wasm_viewport::{
        parity::Comparison, validate_dependencies, Message, Point, Rect, Render, Tile, Usage,
        WorkerFailure,
    };
    use crate::sidecar_admin_policy::ResolvedDependency;
    use setjoin_contracts::ids::Digest;
    use setjoin_mime::pdf::{inspect_pdf_package, PdfAdmissionLimits, PdfAdmissionOutcome};

    const TILE: Tile = Tile {
        width: 100,
        height: 10,
        sha256: Digest([1; 32]),
    };
    const RENDER: Render = Render {
        page: 1,
        zoom: 1.0,
        dpi: 96.0,
    };
    const EXTENT: Point = Point { x: 612.0, y: 792.0 };

    fn build() -> ApprovedBuild {
        let dep = ResolvedDependency {
            name: "pdf-core",
            spdx: "MIT OR Apache-2.0",
            classes: &[],
        };
        validate_dependencies(&["pdf-core"], &[dep]).expect("reviewed fixture")
    }

    fn document(admission: &PdfAdmissionOutcome) -> Document<'_> {
        Document {
            admission,
            page_count: 1,
            signed: false,
            delete_protected: false,
            legal_hold: false,
            worm: false,
        }
    }

    #[test]
    fn qualification_requires_explicit_opt_in_and_cannot_be_the_default() {
        let config = HostConfig::default();
        let policy = config.validate().expect("default policy");
        let editable = PdfAdmissionOutcome::SafeEditable;
        let doc = document(&editable);
        let result = policy.open(ViewportFlag::default(), build(), doc);
        assert_eq!(result.err(), Some(Error::Disabled));
        let enabled = HostConfig {
            default_enabled: true,
            ..config
        };
        assert_eq!(enabled.validate().unwrap_err(), PolicyError::MustDefaultOff);
    }

    #[test]
    fn rejects_zero_excess_and_unbounded_limits_independently() {
        let mut config = HostConfig::default();
        for pages in [0, 4097, u32::MAX] {
            config.budget.memory_pages = pages;
            assert_eq!(config.validate().unwrap_err(), PolicyError::MemoryPages);
        }
        config.budget.memory_pages = 4096;
        for ms in [0, 5001, u32::MAX] {
            config.budget.timeout_ms = ms;
            assert_eq!(config.validate().unwrap_err(), PolicyError::Timeout);
        }
        config.budget.timeout_ms = 5000;
        for ppm in [1001, u32::MAX] {
            config.tolerance_ppm = ppm;
            assert_eq!(config.validate().unwrap_err(), PolicyError::CorpusTolerance);
        }
        config.tolerance_ppm = 1000;
        let policy = config.validate().expect("inclusive ceilings");
        assert_eq!(policy.budget().memory_pages, 4096);
        assert_eq!(policy.budget().timeout_ms, 5000);
    }

    #[test]
    fn worker_header_denies_all_sources_and_network_access_is_independently_forbidden() {
        let config = HostConfig::default();
        let policy = config.validate().expect("default policy");
        let (name, value) = policy.csp_header();
        assert_eq!(name, "Content-Security-Policy");
        assert_eq!(
            value,
            "default-src 'none'; connect-src 'none'; script-src 'none'; worker-src 'none'; \
             object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        );
        let online = HostConfig {
            allow_network: true,
            ..config
        };
        assert_eq!(online.validate().unwrap_err(), PolicyError::NetworkEgress);
    }

    #[test]
    fn rejects_missing_broadened_duplicate_and_injected_policies() {
        for bad in [
            String::new(),
            "connect-src 'none'".to_owned(),
            WORKER_CSP.replace("connect-src 'none'; ", ""),
            WORKER_CSP.replace("connect-src 'none'", "connect-src 'self'"),
            WORKER_CSP.replace("connect-src 'none'", "connect-src 'none' https:"),
            WORKER_CSP.replace("default-src 'none'", "default-src *"),
            WORKER_CSP.replace("worker-src 'none'", "worker-src blob:"),
            WORKER_CSP.replace("script-src 'none'", "script-src 'self'"),
            format!("connect-src *; {WORKER_CSP}"),
            format!("{WORKER_CSP}; connect-src *"),
            format!("{WORKER_CSP}; img-src *"),
            format!("{WORKER_CSP}; report-uri /report"),
            format!("{WORKER_CSP}\r\nX-Extra: value"),
        ] {
            let config = HostConfig {
                worker_csp: &bad,
                ..HostConfig::default()
            };
            assert_eq!(
                config.validate().unwrap_err(),
                PolicyError::ContentSecurityPolicy,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn minimum_budget_is_enforced_on_render_completion() -> Result<(), Error> {
        let policy = HostConfig {
            budget: Budget {
                memory_pages: 1,
                timeout_ms: 1,
            },
            ..HostConfig::default()
        }
        .validate()
        .expect("minimum budget");
        let editable = PdfAdmissionOutcome::SafeEditable;
        let doc = document(&editable);
        let mut view = policy.open(ViewportFlag::WasmQualification, build(), doc)?;
        let usage = Usage {
            peak_pages: 1,
            elapsed_ms: 0,
        };
        for (observed, expected) in [
            (
                Usage {
                    peak_pages: 2,
                    ..usage
                },
                Err(Error::Worker(WorkerFailure::OutOfMemory)),
            ),
            (
                Usage {
                    elapsed_ms: 1,
                    ..usage
                },
                Err(Error::Worker(WorkerFailure::Timeout)),
            ),
            (usage, Ok(TILE)),
        ] {
            let token = view.begin(RENDER, EXTENT)?;
            assert_eq!(view.finish(token, observed, Ok(TILE)), expected);
        }
        Ok(())
    }

    #[test]
    fn p01_rejection_and_read_only_downgrade_survive_qualification() -> Result<(), Error> {
        let inspect =
            |bytes: &[u8]| inspect_pdf_package(bytes, PdfAdmissionLimits::default()).outcome;
        let policy = HostConfig::default().validate().expect("default policy");
        let flag = ViewportFlag::WasmQualification;
        let rejected = inspect(b"invalid");
        let result = policy.open(flag, build(), document(&rejected));
        assert_eq!(result.err(), Some(Error::Rejected));

        let read_only = inspect(b"%PDF-1.7\n/ObjStm\n%%EOF");
        assert!(matches!(read_only, PdfAdmissionOutcome::ReadOnly(_)));
        let mut view = policy.open(flag, build(), document(&read_only))?;
        let token = view.begin(RENDER, EXTENT)?;
        let usage = Usage {
            peak_pages: 1,
            elapsed_ms: 1,
        };
        view.finish(token, usage, Ok(TILE))?;
        view.validate(token, Message::SelectionHitTest(EXTENT), None)?;
        let rect = Rect {
            start: Point { x: 0.0, y: 0.0 },
            end: EXTENT,
        };
        for message in [
            Message::AnnotationOverlay(rect),
            Message::ImeCaret(rect),
            Message::SaveRedactedCopy {
                copy_sha256: TILE.sha256,
            },
        ] {
            assert_eq!(view.validate(token, message, None), Err(Error::ReadOnly));
        }
        assert_eq!(
            view.validate(token, Message::OverrideAdmission, None),
            Err(Error::ServerOnly)
        );
        assert_eq!(
            view.validate(token, Message::NetworkEgress, None),
            Err(Error::NetworkEgress)
        );
        Ok(())
    }

    #[test]
    fn corpus_defaults_to_exact_and_applies_the_validated_per_tile_limit() {
        let group = [Comparison {
            phase_a: TILE,
            phase_b: Tile {
                sha256: Digest([2; 32]),
                ..TILE
            },
            differing_pixels: 1,
        }];
        let corpus = Corpus {
            cjk: &group,
            rotated_pages: &group,
            annotations: &group,
            vector_paths: &group,
        };
        let config = HostConfig::default();
        assert_eq!(config.tolerance_ppm, 0);
        for (tolerance_ppm, expected) in [
            (0, Verdict::Fail),
            (999, Verdict::Fail),
            (1000, Verdict::Pass),
        ] {
            let policy = HostConfig {
                tolerance_ppm,
                ..config
            }
            .validate()
            .expect("bounded tolerance");
            assert_eq!(policy.evaluate(&corpus), expected);
        }
    }
}
