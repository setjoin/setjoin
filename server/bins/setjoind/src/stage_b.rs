//! Optional API services. Only a trusted runtime binding can enable a mount.
#![forbid(unsafe_code)]

mod erp;
mod pdfset;
mod pst;
pub use erp::ErpHost;
pub use pdfset::PdfHost;
pub use pst::PstJobs;

use hyper::{header, Method, Request, Response, StatusCode};
use setjoin_admin_adapters::sidecar_admin::{
    AuditEvent, ReleaseInventory, SidecarAdmin, SidecarAdminConfig, SidecarAdminRoute,
};
use setjoin_authz::{principals::TxFactory, token::KeySource};
use setjoin_edge_contract::routes::{path_score, EdgeRoute, Mount, Scope, Target};
use setjoin_http_adapters::{
    erp_http_router::ErpHttpRouter, routes::with_admin_worker, Body, Intercept,
};
use setjoin_http_wire::response;
use std::sync::Arc;
use tokio::sync::mpsc;

type Handler = Arc<dyn Intercept>;
type Bind = Box<dyn FnOnce(TxFactory) -> Handler + Send + Sync>;

/// No implicit providers, ambient credentials or per-request switches.
#[derive(Default)]
pub struct Services {
    erp: Option<Bind>,
    pdfset: Option<Bind>,
    sidecars: Option<Arc<SidecarAdmin>>,
    pst: Option<Bind>,
}

impl Services {
    /// Install the gateway root mount only for an enabled boot snapshot.
    pub fn with_erp(mut self, router: ErpHttpRouter, host: impl ErpHost) -> Self {
        self.erp = router
            .erp_enabled
            .then(|| Box::new(move |factory| erp::bind(factory, router, host)) as Bind);
        self
    }

    pub fn with_pdfset(mut self, host: impl PdfHost) -> Self {
        self.pdfset = Some(Box::new(move |factory| pdfset::bind(factory, host)));
        self
    }

    pub fn with_sidecar_admin(
        mut self,
        config: SidecarAdminConfig,
        inventory: Arc<dyn ReleaseInventory>,
        audit: mpsc::Sender<AuditEvent>,
    ) -> Self {
        self.sidecars = (config.enabled && config.domain_id > 0)
            .then(|| Arc::new(SidecarAdmin::new(config, inventory, audit)));
        self
    }

    pub fn with_pst_import(mut self, jobs: impl PstJobs) -> Self {
        self.pst = Some(Box::new(move |factory| pst::bind(factory, jobs)));
        self
    }

    pub(crate) fn bind(
        self,
        factory: &TxFactory,
        worker: &setjoin_pg::WorkerPool,
        keys: Arc<impl KeySource + 'static>,
        issuer: &str,
    ) -> Mounts {
        Mounts {
            erp: self.erp.map(|bind| bind(factory.clone())),
            pdfset: self.pdfset.map(|bind| bind(factory.clone())),
            sidecars: self.sidecars.map(|control| {
                Arc::new(SidecarAdminRoute {
                    exec: factory.app_pool().clone(),
                    tx_factory: with_admin_worker(factory, worker),
                    keys,
                    issuer: issuer.to_owned(),
                    control,
                }) as Handler
            }),
            pst: self
                .pst
                .map(|bind| bind(with_admin_worker(factory, worker))),
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Mounts {
    erp: Option<Handler>,
    pdfset: Option<Handler>,
    sidecars: Option<Handler>,
    pst: Option<Handler>,
}

const PDF: &str = "/pdfset/{space}/{node}/{version}";
const LIST: &str = "/admin/domains/{domain}/sidecars";
const ITEM: &str = "/admin/domains/{domain}/sidecars/{app}";
const PST: &str = "/admin/mailboxes/{id}/pst-import/{job}";

#[derive(Clone, Copy)]
pub(crate) enum Endpoint {
    Erp,
    Pdf,
    List,
    Item,
    Pst,
}

impl Endpoint {
    /// Reserve all verbs, including implicit HEAD, before the mux can emit
    /// Allow, challenge a session or redirect a legacy root spelling.
    pub(crate) fn recognize(path: &str) -> Option<Self> {
        let path = path
            .strip_prefix("/api")
            .filter(|p| p.starts_with('/'))
            .unwrap_or(path);
        if path.starts_with(erp::PREFIX) {
            return Some(Self::Erp);
        }
        if !path.starts_with("/pdfset/") && !path.starts_with("/admin/") && !path.contains('%') {
            return None;
        }
        [
            (PDF, Self::Pdf),
            (LIST, Self::List),
            (ITEM, Self::Item),
            (PST, Self::Pst),
        ]
        .into_iter()
        .find_map(|(pattern, endpoint)| path_score(pattern, path).map(|_| endpoint))
    }

    pub(crate) fn budget(self, method: &Method) -> Method {
        match self {
            Self::Erp | Self::Pdf | Self::Pst => Method::POST,
            Self::Item if *method == Method::PUT => Method::PUT,
            Self::List | Self::Item => Method::GET,
        }
    }

    pub(crate) fn handler(
        self,
        table: &crate::RouteTable,
        req: &Request<Body>,
        owner: Option<EdgeRoute<'_>>,
    ) -> Option<Handler> {
        let (path, family, handler) = match self {
            // The ERP catalog owns reducer selection under the gateway root wildcard.
            Self::Erp => {
                let EdgeRoute {
                    scope: Scope::Root,
                    mount: Mount::Root,
                    target: Target::LocalRust,
                    path: "/",
                    method: "*",
                    ..
                } = owner?
                else {
                    return None;
                };
                return table
                    .stage_b
                    .erp
                    .as_ref()
                    .filter(|h| h.matches(req))
                    .cloned();
            }
            Self::Pdf => (PDF, 14, &table.stage_b.pdfset),
            Self::List => (LIST, 8, &table.stage_b.sidecars),
            Self::Item => (ITEM, 8, &table.stage_b.sidecars),
            Self::Pst => (PST, 5, &table.stage_b.pst),
        };
        let handler = handler.as_ref()?;
        let method = self.budget(req.method());
        let selected = if method == *req.method() {
            owner
        } else {
            table.match_edge(&method, req.uri().path())
        }?;
        if selected
            != (EdgeRoute {
                path,
                family,
                method: method.as_str(),
                scope: Scope::Endpoint,
                mount: Mount::Api,
                target: Target::LocalRust,
            })
            || (method == *req.method() && !handler.matches(req))
        {
            return None;
        }
        Some(handler.clone())
    }

    /// ERP checks the reducer before 405. PdfSet checks its Drive binding.
    pub(crate) fn method_error(self, req: &Request<Body>, scheme: &str) -> Option<Response<Body>> {
        if *req.method() == self.budget(req.method()) {
            return None;
        }
        let allow = match self {
            Self::List => "GET",
            Self::Item => "GET, PUT",
            Self::Pst => "POST",
            Self::Erp | Self::Pdf => return None,
        };
        let mut reply =
            response::empty_response(StatusCode::METHOD_NOT_ALLOWED, scheme, &request_id(req));
        reply
            .headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static(allow));
        Some(reply)
    }
}

fn request_id(req: &Request<Body>) -> String {
    response::request_id(
        req.headers().get("x-request-id"),
        response::random_operation().unwrap_or_default(),
    )
}

fn positive(id: &str) -> Option<i64> {
    if id.starts_with('0') || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    id.parse().ok()
}
