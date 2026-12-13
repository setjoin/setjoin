use super::*;
use cases::{FOREIGN_BLOB, OWN_BLOB, UPLOAD_BLOB};
use storage::{BODY, FOREIGN, RAW, UPLOAD};

impl Step<'_> {
    pub(super) fn files(&self, reply: &Reply<'_>, e: &mut Effects) -> Result<()> {
        let status = self.spec.http.ok_or("HTTP route")?.status;
        let problem = |kind: &str, detail: &str| -> Result<()> {
            reply.framed(status, "application/problem+json", &[])?;
            check::same(
                "JMAP problem",
                &wire::problem(kind, status, detail),
                &serde_json::from_slice(reply.bytes)?,
            )?;
            Ok(())
        };
        match self.spec.case {
            "jmap-download-cross-tenant" | "jmap-download-invalid" => {
                problem("blobNotFound", "blob not found")
            }
            "jmap-download"
            | "jmap-download-filename"
            | "jmap-download-delegated"
            | "jmap-download-range"
            | "jmap-download-not-modified"
            | "jmap-download-invalid-range" => self.download(reply, status),
            "jmap-upload" | "jmap-upload-delegated" => self.upload(reply, e, status),
            "jmap-upload-invalid" => problem("accountNotFound", "invalid accountId"),
            "jmap-upload-cross-tenant" => problem("accountNotFound", "account not found"),
            "jmap-upload-over-quota" => problem("overQuota", "storage quota exceeded"),
            "jmap-recovery-raw-invalid" | "jmap-recovery-raw-cross-tenant" => {
                problem("forbidden", "recovery account access denied")
            }
            "jmap-recovery-raw" | "jmap-recovery-raw-s3" | "jmap-recovery-raw-missing" => {
                // The transaction samples the timeline even for a message
                // outside the list of recoverable emails.
                self.recovery_context(e)?;
                if self.spec.case == "jmap-recovery-raw-missing" {
                    return problem("emailNotFound", "recoverable message not found");
                }
                let name = format!(
                    "attachment; filename=\"recovery-{}.eml\"",
                    self.fx.a.inbox_only
                );
                reply.download_headers(
                    status,
                    Some("message/rfc822"),
                    "private, no-store",
                    &[("content-disposition", &name)],
                )?;
                if reply.bytes != RAW {
                    return Err("recovery MIME differs".into());
                }
                Ok(())
            }
            "jmap-attachment-token-cross-tenant" => {
                reply.framed(status, "text/plain; charset=utf-8", &[])?;
                if reply.bytes != b"404 page not found\n" {
                    return Err("invalid unavailable attachment body".into());
                }
                Ok(())
            }
            "jmap-attachment-token-invalid"
            | "jmap-attachment-token-duplicate-account"
            | "jmap-attachment-token-duplicate-hash"
            | "jmap-attachment-token-escaped-duplicate-account"
            | "jmap-attachment-token-escaped-duplicate-hash" => {
                reply.problem(status, "invalid attachment transfer request")
            }
            "jmap-attachment-token-browser" => {
                reply.problem(status, "normal native access session required")
            }
            "jmap-attachment-token-policy-denied" => reply.problem(
                status,
                "attachment transfer is not allowed by current policy",
            ),
            "jmap-attachment-token" => {
                // transfer::check independently verified the returned grant
                // and its exact expiry against the request fixture.
                reply.framed(status, "application/json", &[("pragma", "no-cache")])?;
                let actual: Value = serde_json::from_slice(reply.bytes)?;
                let token = actual["token"].as_str().ok_or("missing transfer grant")?;
                let expiry = actual["expiresAt"].as_str().ok_or("missing grant expiry")?;
                let expected = json!({"token":token,"expiresAt":expiry,"path":format!("/mail-attachment/{OWN_BLOB}"),
                    "sha256":OWN_BLOB,"size":BODY.len().to_string(),"etag":format!("\"{OWN_BLOB}\"")});
                check::same("transfer", &expected, &actual)?;
                Ok(())
            }
            case => Err(format!("missing HTTP case {case}").into()),
        }
    }

    fn recovery_context(&self, e: &mut Effects) -> Result<()> {
        let key = json!({"singleton":true});
        let control = e.original("upgrade_control_state", key.clone())?;
        let wall = e.stamp(
            &e.committed("upgrade_control_state", key.clone())?["continuity_last_wall_clock"],
        )?;
        let boot = if self.turn == 0 {
            &wall
        } else {
            &control["continuity_last_boot_at"]
        };
        e.patch(
            "upgrade_control_state",
            key,
            json!({"continuity_last_boot_epoch":"bba31885-d8f1-4c47-8753-56bf86e59807",
            "continuity_last_wall_clock":wall,"continuity_last_boot_at":boot}),
        )
    }

    fn download(&self, reply: &Reply<'_>, status: u16) -> Result<()> {
        let case = self.spec.case;
        let (hash, body) = if case == "jmap-download-delegated" {
            (FOREIGN_BLOB, FOREIGN)
        } else {
            (OWN_BLOB, BODY)
        };
        let filename = if case == "jmap-download-filename" {
            "attachment"
        } else {
            "inline"
        };
        let disposition = format!("{filename}; filename=\"proof.txt\"");
        let etag = format!("\"{hash}\"");
        let mut headers = vec![
            ("content-disposition", disposition.as_str()),
            ("accept-ranges", "bytes"),
        ];
        let mut cache = "private, max-age=31536000, immutable, no-transform";
        let mut media = Some("text/plain");
        if status != 416 {
            headers.push(("etag", &etag));
        }
        let range;
        let bytes: &[u8] = match status {
            304 => {
                media = None;
                b""
            }
            206 => {
                range = format!("bytes 6-15/{}", body.len());
                headers.push(("content-range", &range));
                &body[6..=15]
            }
            416 => {
                range = format!("bytes */{}", body.len());
                headers.push(("content-range", &range));
                cache = "no-store";
                media = Some("text/plain; charset=utf-8");
                b"invalid range: failed to overlap\n"
            }
            200 => body,
            _ => return Err("unknown download status".into()),
        };
        reply.download_headers(status, media, cache, &headers)?;
        if reply.bytes != bytes {
            return Err("download range bytes differ".into());
        }
        Ok(())
    }

    fn upload(&self, reply: &Reply<'_>, e: &mut Effects, status: u16) -> Result<()> {
        let account = if self.spec.seed == Seed::DelegatedRead {
            self.fx.f.as_ref().unwrap().mailbox
        } else {
            self.fx.a.mailbox
        };
        let user = self.fx.a.user;
        if self.turn == 0 {
            let blob = json!({"sha256":UPLOAD_BLOB});
            let stamp = e.stamp(&e.committed("blobs", blob.clone())?["created_at"])?;
            e.insert("blobs",blob,json!({"minio_ref":format!("mailblobs/{UPLOAD_BLOB}"),"size_bytes":UPLOAD.len(),"content_type":"application/json","created_at":stamp}))?;
            let charge = json!({"blob_sha256":UPLOAD_BLOB,"user_id":user});
            let charged =
                e.stamp(&e.committed("blob_user_charges", charge.clone())?["charged_at"])?;
            e.insert(
                "blob_user_charges",
                charge,
                json!({"size_bytes":UPLOAD.len(),"charged_at":charged}),
            )?;
            e.insert(
                "blob_user_usage",
                json!({"user_id":user}),
                json!({"charged_bytes":UPLOAD.len(),"updated_at":stamp}),
            )?;
            e.insert(
                "blob_gc_state",
                json!({"blob_sha256":UPLOAD_BLOB}),
                json!({"gc_state":"active","last_touched_at":stamp}),
            )?;
        }
        // A retry is deduplicated. Promotion completes the recovery work
        // item and the staged object must already have been removed.
        reply.json(status,&json!({"accountId":account.to_string(),"blobId":UPLOAD_BLOB,"size":UPLOAD.len(),"type":"application/json"}))
    }
}

impl Reply<'_> {
    fn download_headers(
        &self,
        status: u16,
        media: Option<&str>,
        cache: &str,
        extra: &[(&str, &str)],
    ) -> Result<()> {
        check::reply(self.status, self.headers, self.bytes, status, media)?;
        let fixed=[
            ("x-request-id", REQUEST_ID),
            ("x-content-type-options","nosniff"),
            ("x-frame-options","DENY"),
            ("referrer-policy","strict-origin-when-cross-origin"),
            ("cross-origin-opener-policy","same-origin"),
            ("permissions-policy","camera=(self), microphone=(self), autoplay=(self), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()"),
            ("content-security-policy","default-src 'none'; sandbox"),
            ("cache-control",cache)
        ];
        for &(k, v) in fixed.iter().chain(extra) {
            check::header(self.headers, k, Some(v))?;
        }
        let date = self.headers.get("date").ok_or("missing date")?.to_str()?;
        check::header(self.headers, "date", Some(date))?;
        httpdate::parse_http_date(date).map_err(|_| "invalid date")?;
        for name in self.headers.keys().map(|k| k.as_str()) {
            if !matches!(name, "content-type" | "content-length" | "date")
                && !fixed.iter().chain(extra).any(|(k, _)| name == *k)
            {
                return Err(format!("unexpected download header {name}").into());
            }
        }
        Ok(())
    }
}
