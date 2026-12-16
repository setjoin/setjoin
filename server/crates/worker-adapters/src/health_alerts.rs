//! Thin gateway adapter for `system.health_alert` (#457) over `setjoin_platform::health_alerts`.
use crate::webhook::{CloudEvent, Dispatcher};
use serde_json::Value;
use setjoin_platform::health_alerts::{BoxFuture, HealthAlertSink, HealthAlertsTracker};
use std::sync::Arc;

pub type Observer = setjoin_static::health::Alerts;

struct GatewayAlertSink(Dispatcher);

impl HealthAlertSink for GatewayAlertSink {
    fn emit<'a>(&'a self, source: &'a str, kind: &'a str, data: Value) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0.dispatch(&CloudEvent::new(source, kind, data)).await;
        })
    }
}

pub struct HealthAlerts(Arc<HealthAlertsTracker>);

impl HealthAlerts {
    pub fn new(dispatcher: Dispatcher) -> Arc<Self> {
        Arc::new(Self(HealthAlertsTracker::new(Arc::new(GatewayAlertSink(
            dispatcher,
        )))))
    }

    pub fn observer(self: &Arc<Self>) -> Observer {
        let tracker = self.clone();
        Arc::new(move |rows| {
            let tracker = tracker.clone();
            Box::pin(async move { tracker.0.observe(rows).await })
        })
    }
}
