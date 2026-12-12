//! Process-local TZID catalog keyed by `(calendar, TZID)` (#512).
use super::stored_timezone;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use std::{collections::HashMap, sync::RwLock};

#[derive(Default)]
pub struct TimezoneCache {
    values: RwLock<HashMap<(i64, String), String>>,
}

/// The cache key. The mutant `caldav-tz-global-key` restores frozen Go's TZID-only key.
fn key(calendar: i64, tzid: &str) -> (i64, String) {
    let calendar = if setjoin_contracts::mutants::on("caldav-tz-global-key") {
        0
    } else {
        calendar
    };
    (calendar, tzid.to_owned())
}

impl TimezoneCache {
    pub fn replace_catalog(&self, rows: Vec<(i64, String, String)>) {
        let mut values = self
            .values
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Clear cached entries on reload so RLS-scoped `owned_timezone` refreshes
        // updated definitions when the process runs on `setjoin_app`.
        values.clear();
        for (calendar, tzid, standard) in rows {
            if !standard.is_empty() {
                values.insert(key(calendar, &tzid), stored_timezone(&tzid, &standard));
            }
        }
    }

    pub async fn lookup(
        &self,
        tx: &TxFactory,
        user: &UserPrincipal,
        calendar: i64,
        tzid: &str,
    ) -> Option<String> {
        if !tzid.is_empty() && tzid != "UTC" {
            if let Some(value) = self
                .values
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&key(calendar, tzid))
                .cloned()
            {
                return Some(value);
            }
        }
        if let Some(standard) = crate::dav::owned_timezone(tx, user, calendar, tzid)
            .await
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
        {
            let value = stored_timezone(tzid, &standard);
            self.values
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key(calendar, tzid), value.clone());
            return Some(value);
        }
        if !tzid.is_empty() && tzid != "UTC" {
            super::ical::timezone(tzid)
        } else {
            None
        }
    }
}
