//! Family 9 EdgeContract transport and admission. Reducers own rule mutations.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::Value;
use setjoin_authz::{
    principals::{AdminPermissionProof, MutateCapability, TxFactory, UserPrincipal},
    token::KeySource,
    AuthContext, Authorized,
};
use setjoin_edge_contract::{
    generated::{
        AdminDlpReplayInput, AdminRuleInput, AdminRuleUpdateInput, AdminTransportReplayInput,
        ApplyRetroRequest, ApplyRetroResult, CreateRuleResponse, ForwardingCreate, ForwardingEdit,
        InstantiatedRuleResponse, RetroWindowInput, RuleInput, RuleReplayInput, RuleTemplateInput,
        RuleTemplateUpdateInput, RuleTemplateVisibilityInput, RuleUpdateInput, TemplateBindings,
    },
    routes::{match_score, rule_registrations},
};
use setjoin_http_wire::input::{parse_json, read_body, Object};
use setjoin_pg::{AppPool, CommandOutcome, Rejection, StatementFailure, WorkerPool};
use setjoin_rules::{authority, input, templates, CappedError};
use std::{collections::BTreeMap, sync::Arc};

const BODY_CAP: usize = 64 << 10;

pub struct RulesRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub tx_factory: TxFactory,
}

fn registered_path(r: &Request<Body>) -> Option<&'static str> {
    let external = r.uri().path().strip_prefix("/api")?;
    rule_registrations()
        .filter_map(|(method, path)| {
            match_score(method, path, r.method().as_str(), external).map(|score| (score, path))
        })
        .max_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(_, path)| path)
}

fn denied_operation(
    path: &str,
    method: &Method,
    forwarding: bool,
    from_template: bool,
) -> authority::DeniedOperation {
    use authority::DeniedOperation as Operation;
    match (path, method.as_str()) {
        ("/admin/rules", "GET" | "HEAD") => Operation::RuleList,
        ("/admin/rules", "POST") => match (forwarding, from_template) {
            (true, false) => Operation::RuleForwardingCreate,
            (false, true) => Operation::RuleInstantiate,
            _ => Operation::RuleCreate,
        },
        ("/admin/rules/{id}", "GET" | "HEAD") => Operation::RuleRead,
        ("/admin/rules/{id}", "PUT") => Operation::RuleUpdate,
        ("/admin/rules/{id}", "DELETE") => Operation::RuleDelete,
        ("/admin/rules/{id}", "PATCH") => Operation::RuleForwardingUpdate,
        ("/admin/rule-templates", "GET" | "HEAD") => Operation::RuleTemplateList,
        ("/admin/rule-templates", "POST") => Operation::RuleTemplateCreate,
        ("/admin/rule-templates/{id}", "GET" | "HEAD") => Operation::RuleTemplateRead,
        ("/admin/rule-templates/{id}", "PUT") => Operation::RuleTemplateUpdate,
        ("/admin/rule-templates/{id}", "DELETE") => Operation::RuleTemplateDelete,
        ("/admin/rule-templates/{id}/resolve", "GET" | "HEAD") => Operation::RuleTemplateResolve,
        ("/admin/rule-templates/{id}/visibility", "GET" | "HEAD") => {
            Operation::RuleTemplateVisibilityRead
        }
        ("/admin/rule-templates/{id}/visibility", "POST") => Operation::RuleTemplateVisibilitySet,
        ("/admin/rules/replay", "POST") => Operation::TransportReplay,
        ("/admin/dlp/replay", "POST") => Operation::DlpReplay,
        _ => Operation::Unknown,
    }
}

impl<K: KeySource + 'static> Intercept for RulesRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }

    fn matches(&self, r: &Request<Body>) -> bool {
        registered_path(r).is_some()
    }

    fn admits_member(&self, h: hyper::HeaderMap, s: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &h, s)
                .await
                .is_some()
        })
    }

    fn handle(&self, r: Request<Body>, context: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, keys, issuer, tx) = (
            self.exec.clone(),
            self.keys.clone(),
            self.issuer.clone(),
            self.tx_factory.clone(),
        );
        Box::pin(async move {
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                // Shared admission owns authentication challenges and the guest route belt.
                Err(refusal) => return crate::deny::answer(refusal, r, &context).await,
            };
            let Some(op) = crate::jmap::random() else {
                return typed(
                    &r,
                    &context,
                    "",
                    503,
                    "service-unavailable",
                    "service unavailable",
                    None,
                );
            };
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), op);
            let mut request = RuleRequest {
                r,
                context,
                id,
                op,
                tx,
            };
            let result = request.dispatch(&auth).await;
            result.unwrap_or_else(|error| request.render(error))
        })
    }
}

struct Error {
    status: u16,
    kind: &'static str,
    detail: &'static str,
    title: Option<&'static str>,
}

impl Error {
    fn new(status: u16, kind: &'static str, detail: &'static str) -> Self {
        Self {
            status,
            kind,
            detail,
            title: None,
        }
    }

    fn invalid(detail: &'static str) -> Self {
        Self::new(400, "validation-failed", detail)
    }

    fn missing(detail: &'static str) -> Self {
        Self::new(404, "not-found", detail)
    }

    fn forbidden(detail: &'static str) -> Self {
        Self::new(403, "forbidden", detail)
    }

    fn database() -> Self {
        Self::new(500, "internal-error", "database error")
    }

    fn unavailable() -> Self {
        Self::new(503, "service-unavailable", "service unavailable")
    }

    fn unknown() -> Self {
        Self::new(
            503,
            "operation-outcome-unknown",
            "operation outcome unknown",
        )
    }

    fn write(reason: Rejection<StatementFailure>) -> Self {
        match reason {
            Rejection::Statement(error) | Rejection::Body(error) => Self::statement(&error),
            Rejection::Unavailable => Self::unavailable(),
            _ => Self::database(),
        }
    }

    fn replay(error: &StatementFailure) -> Self {
        match error.sqlstate.as_deref() {
            Some("57014" | "55P03") => Self::unavailable(),
            _ => Self::statement(error),
        }
    }

    fn statement(error: &StatementFailure) -> Self {
        // PostgreSQL text may contain program data or catalog details.
        match error.sqlstate.as_deref() {
            Some("2201B") => Self::invalid("invalid rule regular expression"),
            Some("22003") => Self::invalid("rule numeric operand is out of range"),
            Some("22P02" | "22P05" | "22021") => Self::invalid("invalid rule program or operand"),
            Some("BZ162") if error.message == "mailbox not found" => {
                Self::invalid("mailbox not found")
            }
            Some("23514") if error.hint.as_deref() == Some("personal_rule_cap") => {
                Self::invalid("rule limit reached for this mailbox")
            }
            Some("BZ162" | "23503" | "23514") => Self::invalid("invalid rule configuration"),
            Some("42501") => Self::forbidden("forbidden"),
            _ => Self::database(),
        }
    }
}

impl From<&'static str> for Error {
    fn from(detail: &'static str) -> Self {
        Self::invalid(detail)
    }
}

struct RuleRequest {
    r: Request<Body>,
    context: RequestContext,
    id: String,
    op: [u8; 16],
    tx: TxFactory,
}

type Reply = Result<Response<Body>, Error>;

impl RuleRequest {
    async fn dispatch(&mut self, auth: &Authorized) -> Reply {
        let path = registered_path(&self.r).ok_or_else(|| Error::missing("route not found"))?;
        let work = self.dispatch_path(path, auth);
        if matches!(
            path,
            "/settings/rules/replay" | "/admin/rules/replay" | "/admin/dlp/replay"
        ) {
            return tokio::time::timeout(setjoin_rules::REPLAY_TIMEOUT, work)
                .await
                .map_err(|_| Error::unavailable())?;
        }
        work.await
    }

    async fn dispatch_path(&mut self, path: &str, auth: &Authorized) -> Reply {
        let client_ip = self.context.identity.client_ip.to_string();
        if path == "/settings/rules/apply/{actionId}" {
            return self.apply_status(auth, &client_ip).await;
        }
        if path == "/settings/rules/replay" {
            return self.preview(auth, &client_ip).await;
        }
        let user = self
            .tx
            .mint_user_from_authorized(auth, &client_ip)
            .await
            .map_err(|_| Error::database())?;
        if path.starts_with("/admin/") {
            return self.admin(path, auth, &user, &client_ip).await;
        }
        match path {
            "/settings/rule-templates" => {
                self.read(templates::list(&self.tx, &user, auth.context().signed_admin()).await)
            }
            "/settings/rules-list" => {
                self.read(setjoin_rules::personal_list(&self.tx, &user).await)
            }
            _ => self.personal(path, auth, &client_ip).await,
        }
    }

    async fn preview(&mut self, auth: &Authorized, client_ip: &str) -> Reply {
        use setjoin_authz::principals::PrincipalError;

        let mailbox = self
            .tx
            .mint_primary_mailbox_from_authorized(auth, client_ip)
            .await
            .map_err(|error| match error {
                PrincipalError::Unavailable(_) => Error::unavailable(),
                _ => Error::forbidden("forbidden"),
            })?;
        let read = mailbox
            .require_owner()
            .and_then(|_| mailbox.require_read())
            .map_err(|_| Error::forbidden("forbidden"))?;
        let draft: RuleReplayInput = self.decode_personal().await?;
        input::validate_programs(Some(&draft.conditions), Some(&draft.actions), true)?;
        let result = setjoin_rules::replay_personal(&self.tx, &read, &draft)
            .await
            .map_err(|error| Error::replay(&error))?;
        self.json(&result, StatusCode::OK)
    }

    async fn personal(&mut self, path: &str, auth: &Authorized, client_ip: &str) -> Reply {
        if auth.context().mailbox_id() == 0 {
            return Err(Error::new(500, "internal-error", "mailbox not found"));
        }
        let mailbox = self
            .tx
            .mint_primary_mailbox_from_authorized(auth, client_ip)
            .await
            .map_err(|_| Error::database())?;
        let mutate = mailbox
            .require_mutate()
            .map_err(|_| Error::forbidden("forbidden"))?;
        if path == "/settings/rules/{id}/apply" {
            let target = self.target("invalid rule id")?;
            return self.apply(&mutate, target).await;
        }
        if path == "/settings/rules" {
            let body: RuleInput = self.decode_personal().await?;
            input::validate_name(Some(&body.name), true)?;
            input::validate_programs(Some(&body.conditions), Some(&body.actions), true)?;
            let id = self.capped(
                setjoin_rules::personal_create(&self.tx, &mutate, &body, self.op).await,
                Error::invalid("rule limit reached for this mailbox"),
            )?;
            return self.created(&id);
        }
        let target = self.target("invalid rule id")?;
        let outcome = if self.r.method() == Method::DELETE {
            self.check_delete_body().await?;
            setjoin_rules::personal_delete(&self.tx, &mutate, target, self.op).await
        } else {
            let body: RuleUpdateInput = self.decode_personal().await?;
            input::validate_name(body.name.as_deref(), true)?;
            input::validate_programs(body.conditions.as_ref(), body.actions.as_deref(), true)?;
            setjoin_rules::personal_update(&self.tx, &mutate, target, &body, self.op).await
        };
        self.changed(outcome, Error::missing("rule not found"))
    }

    async fn apply_status(&self, auth: &Authorized, client_ip: &str) -> Reply {
        let target = setjoin_contracts::ids::parse_uuid(&self.segment(5))
            .ok_or_else(|| Error::missing("apply job not found"))?;
        let user = self
            .tx
            .mint_user_from_authorized(auth, client_ip)
            .await
            .map_err(|_| Error::unavailable())?;
        let body = setjoin_rules::apply_status(&self.tx, &user, &target)
            .await
            .map_err(|_| Error::unavailable())?
            .ok_or_else(|| Error::missing("apply job not found"))?;
        Ok(self.reply(body, StatusCode::OK))
    }

    async fn apply(&mut self, mutate: &MutateCapability, target: i64) -> Reply {
        let bytes = self.bytes(BODY_CAP).await?;
        let body: Option<Object<ApplyRetroRequest>> = parse(&bytes).map_err(|error| {
            if parse_json::<serde_json::Value>(&bytes)
                .is_ok_and(|value| value["window"].is_string())
            {
                Error::invalid("window must be 90d, 1y, or all")
            } else {
                error
            }
        })?;
        let window = match body.and_then(|Object(body)| body.window) {
            Some(RetroWindowInput::V1y) => "1y",
            Some(RetroWindowInput::All) => "all",
            _ => "90d",
        };
        let action_id = self.capped(
            setjoin_rules::apply(&self.tx, mutate, target, window, self.op).await,
            Error {
                title: Some("Too many active rule sweeps"),
                ..Error::new(429, "rate-limited", "this mailbox already has the maximum number of rule sweeps in progress; wait for one to finish")
            },
        )?;
        self.json(
            &ApplyRetroResult {
                action_id,
                status: "queued".into(),
            },
            StatusCode::ACCEPTED,
        )
    }

    async fn admin(
        &mut self,
        path: &str,
        auth: &Authorized,
        user: &UserPrincipal,
        ip: &str,
    ) -> Reply {
        let required: &[&str] = if path == "/admin/dlp/replay" {
            &["mail.security"]
        } else if matches!(*self.r.method(), Method::GET | Method::HEAD) {
            &authority::MAIL_CONSOLE
        } else {
            &authority::PIPELINE
        };
        let grants = authority::resolve(&self.tx, user, auth.context())
            .await
            .unwrap_or_else(|_| authority::lookup_failed());
        let admin = self.tx.mint_admin_from_authorized(auth, ip).await.ok();
        let proof = admin.as_ref().and_then(|admin| {
            grants.first_matching(required)?;
            admin.require_global_permission(required).ok()
        });
        let Some(proof) = proof else {
            let operation = denied_operation(
                path,
                self.r.method(),
                self.query("forwarding").is_some(),
                self.query("from_template").is_some(),
            );
            authority::denied(&self.tx, user, operation, self.op).await;
            return Err(Error::forbidden("Forbidden"));
        };

        if path == "/admin/dlp/replay" {
            let draft: AdminDlpReplayInput = self.decode(BODY_CAP).await?;
            let confidence = draft
                .min_confidence
                .as_f64()
                .filter(|value| (0.0..=1.0).contains(value))
                .ok_or_else(|| Error::invalid("invalid DLP confidence"))?;
            let result = setjoin_rules::replay_dlp(&self.tx, &proof, ip, &draft, confidence as f32)
                .await
                .map_err(|error| match error.sqlstate.as_deref() {
                    Some("2201B" | "22P02" | "22021" | "22P05") => {
                        Error::invalid("invalid DLP policy")
                    }
                    _ => Error::replay(&error),
                })?;
            return self.json(&result, StatusCode::OK);
        }
        if path == "/admin/rules/replay" {
            let draft: AdminTransportReplayInput = self.decode(BODY_CAP).await?;
            input::validate_programs(Some(&draft.conditions), Some(&draft.actions), false)?;
            let result = setjoin_rules::replay_transport(&self.tx, &proof, ip, &draft)
                .await
                .map_err(|error| Error::replay(&error))?;
            return self.json(&result, StatusCode::OK);
        }
        if path.starts_with("/admin/rule-templates") {
            return self.admin_template(path, user, &proof).await;
        }
        if path == "/admin/rules" && matches!(*self.r.method(), Method::GET | Method::HEAD) {
            let mailbox = self
                .query("mailboxId")
                .filter(|value| !value.is_empty())
                .map(|value| crate::admin_identity_input::atoi(&value));
            let forwarding = self.query("forwarding").as_deref() == Some("1");
            let mut response =
                self.read(setjoin_rules::admin_list(&self.tx, &proof, mailbox, forwarding).await)?;
            if forwarding
                && auth.context().mailbox_id() > 0
                && admin.is_some_and(|admin| {
                    admin
                        .require_global_permission(&authority::PIPELINE)
                        .is_ok()
                })
            {
                response.headers_mut().insert(
                    "x-setjoin-manage-forwarding",
                    hyper::header::HeaderValue::from_static("true"),
                );
            }
            return Ok(response);
        }
        if path == "/admin/rules" {
            return self.admin_create(&proof, auth.context()).await;
        }
        let target = self.target("invalid rule id")?;
        match *self.r.method() {
            Method::GET | Method::HEAD => self.found(
                setjoin_rules::admin_get(&self.tx, &proof, target).await,
                "rule not found",
            ),
            Method::DELETE => {
                self.check_delete_body().await?;
                self.changed(
                    setjoin_rules::admin_delete(&self.tx, &proof, target, self.op).await,
                    Error::missing("rule not found"),
                )
            }
            Method::PATCH => self.forwarding(&proof, auth.context(), Some(target)).await,
            _ => {
                let body: AdminRuleUpdateInput = self.decode(BODY_CAP).await?;
                input::validate_name(body.name.as_deref(), false)?;
                input::validate_programs(body.conditions.as_ref(), body.actions.as_deref(), false)?;
                if body
                    .mailbox_id
                    .flatten()
                    .is_some_and(|mailbox| mailbox <= 0)
                {
                    return Err(Error::invalid("invalid mailbox id"));
                }
                self.changed(
                    setjoin_rules::admin_update(&self.tx, &proof, target, &body, self.op).await,
                    Error::missing("rule not found"),
                )
            }
        }
    }

    async fn admin_create(&mut self, proof: &AdminPermissionProof, auth: &AuthContext) -> Reply {
        let template = self.query("from_template");
        if let Some(mode) = self.query("forwarding") {
            if mode != "1" || template.is_some() {
                return Err(Error::invalid("invalid forwarding mode"));
            }
            return self.forwarding(proof, auth, None).await;
        }
        if let Some(template) = template.filter(|value| !value.is_empty()) {
            let target = template
                .parse()
                .map_err(|_| Error::invalid("invalid template id"))?;
            let body: Option<TemplateBindings> = self.decode(BODY_CAP).await?;
            let template = templates::load(&self.tx, proof, target)
                .await
                .map_err(|_| Error::database())?
                .ok_or_else(|| Error::missing("template not found"))?;
            let params =
                body.map_or_else(Default::default, |body| body.extra.into_iter().collect());
            let outcome = templates::instantiate(
                &self.tx,
                proof,
                auth.mailbox_id(),
                &template,
                &params,
                self.op,
            )
            .await?;
            let id = Self::committed(outcome)?
                .parse()
                .map_err(|_| Error::database())?;
            return self.json(
                &InstantiatedRuleResponse {
                    id,
                    name: template.name,
                    category: template.category,
                },
                StatusCode::CREATED,
            );
        }

        let body: AdminRuleInput = self.decode(BODY_CAP).await?;
        input::validate_name(Some(&body.name), false)?;
        input::validate_programs(Some(&body.conditions), Some(&body.actions), false)?;
        let mailbox = body.mailbox_id.flatten();
        if body.is_transport_rule.unwrap_or(false) != mailbox.is_none() {
            return Err(Error::invalid("mailbox scope does not match rule type"));
        }
        if mailbox.is_some_and(|mailbox| mailbox <= 0) {
            return Err(Error::invalid("invalid mailbox id"));
        }
        let id =
            Self::committed(setjoin_rules::admin_create(&self.tx, proof, &body, self.op).await)?;
        self.created(&id)
    }

    async fn forwarding(
        &mut self,
        proof: &AdminPermissionProof,
        auth: &AuthContext,
        target: Option<i64>,
    ) -> Reply {
        if auth.mailbox_id() <= 0 {
            return Err(Error::forbidden("primary mailbox required"));
        }
        let (edit, address, keep) = if let Some(target) = target {
            if target <= 0 || self.query("from_template").is_some() {
                return Err(Error::invalid("invalid forwarding edit"));
            }
            let form: ForwardingEdit = self.decode(BODY_CAP).await?;
            let observed = serde_json::Value::Array(form.observed_actions).to_string();
            (Some((target, observed)), form.address, form.keep_original)
        } else {
            let form: ForwardingCreate = self.decode(BODY_CAP).await?;
            (None, form.address, form.keep_original.unwrap_or(true))
        };
        let value = Self::committed(
            setjoin_rules::admin_forwarding_save(
                &self.tx,
                proof,
                auth.mailbox_id(),
                edit,
                &address,
                keep,
                self.op,
            )
            .await,
        )?;
        match value.as_str() {
            "invalid" => Err(Error::invalid("invalid forwarding destination")),
            "missing" => Err(Error::missing("mailbox or rule not found")),
            "conflict" => Err(Error::new(409, "conflict", "forwarding rule changed")),
            _ if target.is_none() => self.created(&value),
            _ if value.parse::<i64>().ok() == target => Ok(self.no_content()),
            _ => Err(Error::database()),
        }
    }

    async fn admin_template(
        &mut self,
        path: &str,
        user: &UserPrincipal,
        proof: &AdminPermissionProof,
    ) -> Reply {
        if path == "/admin/rule-templates" {
            if self.r.method() != Method::POST {
                return self.read(templates::list(&self.tx, user, true).await);
            }
            let body: RuleTemplateInput = self.decode(BODY_CAP).await?;
            input::validate_template(
                Some(&body.name),
                Some(&body.category),
                body.parameters.as_deref(),
                Some(&body.conditions),
                Some(&body.actions),
            )?;
            let id = Self::committed(templates::create(&self.tx, proof, &body, self.op).await)?;
            return self.created(&id);
        }
        let target = self.target("invalid template id")?;
        match (path, self.r.method().clone()) {
            ("/admin/rule-templates/{id}/resolve", _) => self.found(
                templates::resolve(&self.tx, user, target).await,
                "template not found",
            ),
            ("/admin/rule-templates/{id}/visibility", Method::POST) => {
                let body: Option<RuleTemplateVisibilityInput> = self.decode(BODY_CAP).await?;
                let body = body.unwrap_or(RuleTemplateVisibilityInput {
                    user_id: None,
                    hidden: None,
                });
                let outcome =
                    templates::set_visibility(&self.tx, proof, target, &body, self.op).await;
                if let CommandOutcome::RolledBack(Rejection::Statement(ref failure)) = outcome {
                    if failure.sqlstate.as_deref() == Some("23503") {
                        return Err(Error::database());
                    }
                }
                Self::committed(outcome)?;
                Ok(self.no_content())
            }
            ("/admin/rule-templates/{id}/visibility", _) => {
                self.read(templates::visibility(&self.tx, user, target).await)
            }
            (_, Method::DELETE) => {
                self.check_delete_body().await?;
                self.changed(
                    templates::delete(&self.tx, proof, target, self.op).await,
                    Error::forbidden("cannot delete system template or template not found"),
                )
            }
            (_, Method::PUT) => {
                let body: RuleTemplateUpdateInput = self.decode(BODY_CAP).await?;
                input::validate_template(
                    body.name.as_deref(),
                    body.category.as_deref(),
                    body.parameters.as_deref(),
                    body.conditions.as_ref(),
                    body.actions.as_deref(),
                )?;
                self.changed(
                    templates::update(&self.tx, proof, target, &body, self.op).await,
                    Error::missing("template not found"),
                )
            }
            _ => self.found(
                templates::get(&self.tx, user, target).await,
                "template not found",
            ),
        }
    }

    fn query(&self, key: &str) -> Option<String> {
        crate::admin_identity_input::query(self.r.uri(), key)
    }

    fn segment(&self, index: usize) -> String {
        decoded(
            self.r
                .uri()
                .path()
                .split('/')
                .nth(index)
                .unwrap_or_default(),
        )
    }

    fn target(&self, detail: &'static str) -> Result<i64, Error> {
        self.segment(4).parse().map_err(|_| Error::invalid(detail))
    }

    async fn bytes(&mut self, cap: usize) -> Result<Vec<u8>, Error> {
        read_body(&mut self.r, cap).await.map_err(|status| {
            if status == 413 {
                Error::new(413, "too-large", "request body exceeds the allowed size")
            } else {
                Error::new(400, "invalid-json", "could not read request body")
            }
        })
    }

    async fn check_delete_body(&mut self) -> Result<(), Error> {
        let bytes = self.bytes(BODY_CAP).await?;
        if !bytes.is_empty() {
            parse::<Object<serde::de::IgnoredAny>>(&bytes)?;
        }
        Ok(())
    }

    async fn decode<T: serde::de::DeserializeOwned>(&mut self, cap: usize) -> Result<T, Error> {
        let body: Option<Object<Value>> = parse(&self.bytes(cap).await?)?;
        decode_command(body.map_or(Value::Null, |Object(value)| value))
    }

    async fn decode_personal<T: serde::de::DeserializeOwned>(&mut self) -> Result<T, Error> {
        let bytes = self.bytes(BODY_CAP).await?;
        // Measure the supplied JSON bytes, including whitespace inside programs.
        let programs: BTreeMap<String, &serde_json::value::RawValue> = parse(&bytes)?;
        let size = |key| programs.get(key).map_or(0, |value| value.get().len());
        input::validate_personal_program_size(size("conditions"), size("actions"))?;
        // The map above already checked the complete document and required named fields.
        decode_command(serde_json::from_slice(&bytes).map_err(invalid_json)?)
    }

    fn read(&self, result: Result<String, StatementFailure>) -> Reply {
        result
            .map(|body| self.reply(body, StatusCode::OK))
            .map_err(|_| Error::database())
    }

    fn found(
        &self,
        result: Result<Option<String>, StatementFailure>,
        missing: &'static str,
    ) -> Reply {
        let body = result
            .map_err(|_| Error::database())?
            .ok_or_else(|| Error::missing(missing))?;
        Ok(self.reply(body, StatusCode::OK))
    }

    fn committed(outcome: CommandOutcome<String, StatementFailure>) -> Result<String, Error> {
        match outcome {
            CommandOutcome::Committed(value) => Ok(value),
            CommandOutcome::Unknown { .. } => Err(Error::unknown()),
            CommandOutcome::RolledBack(reason) => Err(Error::write(reason)),
        }
    }

    fn capped(
        &self,
        outcome: CommandOutcome<String, CappedError>,
        limit: Error,
    ) -> Result<String, Error> {
        match outcome {
            CommandOutcome::Committed(value) => Ok(value),
            CommandOutcome::Unknown { .. } => Err(Error::unknown()),
            CommandOutcome::RolledBack(Rejection::Body(CappedError::CapReached)) => Err(limit),
            CommandOutcome::RolledBack(
                Rejection::Statement(error) | Rejection::Body(CappedError::Statement(error)),
            ) => Err(match error.sqlstate.as_deref() {
                Some("BZ121") => Error::missing("rule not found"),
                Some("BZ120") => Error::invalid("invalid request"),
                Some("BZ003") => Error::forbidden("mailbox owner required"),
                _ => Error::statement(&error),
            }),
            CommandOutcome::RolledBack(Rejection::Unavailable) => Err(Error::new(
                503,
                "service-unavailable",
                "service unavailable",
            )),
            _ => Err(Error::database()),
        }
    }

    fn changed(&self, outcome: CommandOutcome<String, StatementFailure>, missing: Error) -> Reply {
        if Self::committed(outcome)? == "true" {
            Ok(self.no_content())
        } else {
            Err(missing)
        }
    }

    fn created(&self, id: &str) -> Reply {
        let id = id.parse().map_err(|_| Error::database())?;
        self.json(&CreateRuleResponse { id }, StatusCode::CREATED)
    }

    fn no_content(&self) -> Response<Body> {
        self.reply(String::new(), StatusCode::NO_CONTENT)
    }

    fn json(&self, body: &impl serde::Serialize, status: StatusCode) -> Reply {
        let body = serde_json::to_string(body).map_err(|_| Error::database())?;
        Ok(self.reply(body + "\n", status))
    }

    fn reply(&self, body: String, status: StatusCode) -> Response<Body> {
        let mut response =
            crate::jmap::reply::response(body, self.context.identity.proto, self.id.clone());
        *response.status_mut() = status;
        if status == StatusCode::NO_CONTENT {
            response.headers_mut().remove("content-type");
        }
        response
    }

    fn render(&self, error: Error) -> Response<Body> {
        typed(
            &self.r,
            &self.context,
            &self.id,
            error.status,
            error.kind,
            error.detail,
            error.title,
        )
    }
}

fn parse<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, Error> {
    parse_json(bytes).map_err(invalid_json)
}

fn invalid_json(_: serde_json::Error) -> Error {
    Error::new(400, "invalid-json", "invalid JSON")
}

/// Serde accepts positional arrays for derived structs, even inside untagged
/// condition unions. A list is a valid program only when its entries are objects.
fn decode_command<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, Error> {
    fn named_conditions(program: &Value) -> bool {
        program
            .as_array()
            .or_else(|| program.get("conditions")?.as_array())
            .is_none_or(|nodes| {
                nodes
                    .iter()
                    .all(|node| node.is_object() && named_conditions(node))
            })
    }
    if !named_conditions(&value["conditions"])
        || ["actions", "parameters"].iter().any(|key| {
            value[key]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| !item.is_object()))
        })
    {
        return Err(Error::new(400, "invalid-json", "invalid JSON"));
    }
    serde_json::from_value(value).map_err(invalid_json)
}

fn decoded(path: &str) -> String {
    setjoin_http_wire::query::path_text(path)
}

fn typed(
    r: &Request<Body>,
    c: &RequestContext,
    id: &str,
    status: u16,
    kind: &str,
    detail: &str,
    title: Option<&str>,
) -> Response<Body> {
    let kind = format!("https://setjoin.com/errors/{kind}");
    let external_path = decoded(r.uri().path());
    let path = external_path.strip_prefix("/api").unwrap_or(&external_path);
    let mut p = crate::problem::Problem::new(status, detail)
        .kind(&kind)
        .instance(path);
    if let Some(title) = title {
        p = p.title(title);
    }
    crate::mailboxes::render(p, Some(&crate::mailboxes::language(r)), c, id)
}

#[cfg(test)]
mod response_projection {
    use super::{AppPool, CappedError, CommandOutcome, Error, Rejection, RuleRequest, TxFactory};
    use crate::problems::response_projection::*;
    use serde_json::json;

    fn request() -> RuleRequest {
        // This response adapter stores a factory. The empty configuration
        // contains no endpoint and no connection is checked out.
        let pool = AppPool::from_dsn_with("", 1, Default::default()).unwrap();
        RuleRequest {
            r: hyper::Request::builder()
                .uri("/api/settings/rules")
                .body(Default::default())
                .unwrap(),
            context: context(),
            id: REQUEST_ID.into(),
            op: [0; 16],
            tx: TxFactory::new(pool),
        }
    }

    #[tokio::test]
    async fn rule_limit_and_rollback_have_different_public_results() {
        let req = request();
        let project = |outcome| {
            req.capped(
                outcome,
                Error::invalid("rule limit reached for this mailbox"),
            )
        };
        assert!(
            matches!(project(CommandOutcome::Committed("done".into())), Ok(value) if value == "done")
        );
        for (reason, status, kind, detail) in [
            (
                Rejection::Body(CappedError::CapReached),
                400,
                "validation-failed",
                "rule limit reached for this mailbox",
            ),
            (
                Rejection::Body(CappedError::Statement(failure("BZ120"))),
                400,
                "validation-failed",
                "invalid request",
            ),
            (
                Rejection::Statement(failure("BZ121")),
                404,
                "not-found",
                "rule not found",
            ),
            (
                Rejection::Statement(failure("BZ003")),
                403,
                "forbidden",
                "mailbox owner required",
            ),
            (
                Rejection::Statement(failure("22P02")),
                400,
                "validation-failed",
                "invalid rule program or operand",
            ),
            (
                Rejection::Unavailable,
                503,
                "service-unavailable",
                "service unavailable",
            ),
            (
                Rejection::CommitRefused("40001".into()),
                500,
                "internal-error",
                "database error",
            ),
        ] {
            let error = project(CommandOutcome::RolledBack(reason)).unwrap_err();
            assert_problem(
                req.render(error),
                status,
                detail,
                "/settings/rules",
                Some("en"),
                json!({"type":format!("https://setjoin.com/errors/{kind}")}),
            )
            .await;
        }
    }

    #[tokio::test]
    async fn a_failed_rule_read_is_distinct_from_a_missing_rule() {
        let req = request();
        let errors = [
            req.read(Err(failure("XX000"))).unwrap_err(),
            req.found(Err(failure("XX000")), "rule not found")
                .unwrap_err(),
            Error::write(Rejection::CommitRefused("40001".into())),
            Error::replay(&failure("XX000")),
        ];
        for error in errors {
            assert_problem(
                req.render(error),
                500,
                "database error",
                "/settings/rules",
                Some("en"),
                json!({"type":"https://setjoin.com/errors/internal-error"}),
            )
            .await;
        }
        let missing = req.found(Ok(None), "rule not found").unwrap_err();
        assert_problem(
            req.render(missing),
            404,
            "rule not found",
            "/settings/rules",
            Some("en"),
            json!({"type":"https://setjoin.com/errors/not-found"}),
        )
        .await;
    }
}
