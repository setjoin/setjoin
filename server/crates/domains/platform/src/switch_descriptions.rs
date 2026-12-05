//! Plain-language descriptions for the installed operator switch registry.
pub(super) fn description(key: &str) -> Option<&'static str> {
    Some(match key {
        "approval.group_moderation" => {
            "Require approval before delivering messages to moderated groups."
        }
        "approval.guest_invite" => "Send guest invitations through the approval workflow.",
        "approval.hr_expense" => "Route expense requests to designated approvers.",
        "approval.hr_leave" => "Route leave requests to designated approvers.",
        "approval.mail_external" => "Route eligible external mail through an approval workflow.",
        "approval.rbac" => "Require approval for eligible changes to administrative roles.",
        "chat.chain_notary" => "Record verification evidence for the Chat audit chain.",
        "chat.channel_creation" => "Allow users to create Chat channels.",
        "dengbao.sod_mode" => "Keep system, security and audit administrator roles separate.",
        "drive.space_creation" => "Allow users to create shared Drive spaces.",
        "feature.ad_sync" => "Synchronize directory accounts from Active Directory.",
        "feature.agent_access" => "Allow authorized agents to use Setjoin tools.",
        "feature.antiphish_contact_graph" => {
            "Check sender relationships for signs of impersonation."
        }
        "feature.antiphish_display_name" => "Check sender display names for impersonation.",
        "feature.antiphish_lookalike" => "Check for sender domains that resemble trusted domains.",
        "feature.antiphish_strict_mode" => {
            "Apply stricter handling to suspected phishing messages."
        }
        "feature.app_passwords" => {
            "Allow compatible mail clients to authenticate with app passwords."
        }
        "feature.arc" => "Check authentication results preserved by forwarding mail servers.",
        "feature.biometric_unlock" => "Allow biometric unlock on supported devices.",
        "feature.booking_pages" => "Let people offer appointment times on a booking page.",
        "feature.caldav" => "Allow calendar clients to synchronize events using CalDAV.",
        "feature.captcha" => "Challenge suspicious sign-in attempts with a CAPTCHA.",
        "feature.carddav" => "Allow address book clients to synchronize contacts using CardDAV.",
        "feature.chat" => "Let people exchange messages in Chat.",
        "feature.chat_compliance" => "Apply compliance controls to Chat content.",
        "feature.clamav" => "Scan mail attachments for malware with ClamAV.",
        "feature.conditional_access" => {
            "Evaluate conditional access policies when granting access."
        }
        "feature.dane" => "Validate mail server TLS certificates using DNS records.",
        "feature.device_lockdown" => "Apply organization device restrictions.",
        "feature.device_telemetry" => "Collect device information for administrators.",
        "feature.device_trust_enforcement" => {
            "Enforce device trust requirements when granting access."
        }
        "feature.directory_group_authority" => "Use directory group membership to govern access.",
        "feature.disable_basic_auth" => "Block clients that sign in with basic authentication.",
        "feature.dkim" => "Use domain signatures to authenticate email.",
        "feature.dlp" => "Apply data loss prevention policies to messages.",
        "feature.dmarc" => "Evaluate sender domain policy against mail authentication results.",
        "feature.dmarc_reporting" => "Generate domain authentication reports for mail operators.",
        "feature.dnssec" => "Validate signed DNS responses.",
        "feature.drive" => "Let people store, share and access files in Drive.",
        "feature.drive_access_governance" => {
            "Apply access governance controls to shared Drive files."
        }
        "feature.drive_compliance" => "Apply compliance controls to Drive files.",
        "feature.drive_emergency_access" => "Allow governed emergency access to Drive content.",
        "feature.exchange_replacement_assessment" => {
            "Assess readiness for migrating from Exchange."
        }
        "feature.external_sender_first_time" => {
            "Flag external senders who have not contacted the recipient before."
        }
        "feature.external_sender_name_spoof" => {
            "Flag external senders whose names resemble internal users."
        }
        "feature.external_sender_warn" => {
            "Show recipients a warning for messages from outside the organization."
        }
        "feature.federation" => "Allow collaboration with federated organizations.",
        "feature.forgot_password" => {
            "Allow users to start account recovery when they forget a password."
        }
        "feature.forgot_password_push" => "Use a trusted device to approve password recovery.",
        "feature.gal_carddav" => "Make the global address list available to CardDAV clients.",
        "feature.geo_block" => "Apply geographic access restrictions.",
        "feature.greylisting" => "Temporarily defer mail from unfamiliar sending servers.",
        "feature.guest_accounts" => {
            "Allow invited guests to use their assigned collaboration apps."
        }
        "feature.imap" => "Allow mail clients to read and synchronize messages using IMAP.",
        "feature.journaling" => "Capture journal copies of messages for compliance.",
        "feature.kerberos" => "Allow Kerberos single sign-on.",
        "feature.ldap_gal" => {
            "Allow directory clients to look up the global address list using LDAP."
        }
        "feature.link_protect_rewrite" => "Rewrite links in messages for protection when opened.",
        "feature.link_protect_safebrowsing" => "Check message links against Safe Browsing.",
        "feature.link_protect_spamhaus" => "Check message links against Spamhaus reputation data.",
        "feature.link_protect_strict_mode" => {
            "Apply stricter handling when checking links in messages."
        }
        "feature.mailbox_lifecycle_retention" => {
            "Apply retention rules during mailbox lifecycle changes."
        }
        "feature.mdm" => "Manage enrolled devices through organization policies.",
        "feature.meet" => "Let people join and host meetings.",
        "feature.meet_breakouts" => "Allow meeting hosts to open breakout rooms.",
        "feature.meet_captions" => "Provide live captions during meetings.",
        "feature.meet_document_presentation" => "Allow sharing a Drive document during a meeting.",
        "feature.meet_local_recording" => {
            "Allow eligible participants to record meetings on their devices."
        }
        "feature.meet_recording" => "Allow hosts to record meetings on the server.",
        "feature.meet_semantic_recording" => "Create structured recordings of meeting activity.",
        "feature.ml_spam" => "Use a learned model to help identify spam.",
        "feature.mta_sts" => "Honor published TLS requirements for mail delivery.",
        "feature.office_editing" => "Open supported Drive documents in the online Office editor.",
        "feature.office_local_open" => "Open supported Drive files in a local Office application.",
        "feature.office_managed_delivery" => {
            "Manage the online Office editor installation through Setjoin."
        }
        "feature.oidc" => "Allow sign-in through an OpenID Connect identity provider.",
        "feature.oidc_op" => "Provide OpenID Connect sign-in to relying applications.",
        "feature.rate_limit" => "Limit request rates to reduce abuse.",
        "feature.rbl" => "Check incoming mail servers against reputation blocklists.",
        "feature.require_mfa" => "Require a second factor for sign-in.",
        "feature.retention" => "Apply retention policies to stored organization data.",
        "feature.saml" => "Allow single sign-on using SAML.",
        "feature.smime_verify" => "Verify S/MIME signatures on messages.",
        "feature.smtp_inbound" => "Accept incoming mail from other mail servers.",
        "feature.smtp_submission" => {
            "Allow authenticated mail clients to submit outgoing messages."
        }
        "feature.spam_ml_detectors" => "Check message characteristics for additional spam signals.",
        "feature.spam_scoring" => "Score incoming messages for spam.",
        "feature.spf" => "Check whether a sending server is authorized by the sender domain.",
        "feature.spray_detect" => "Detect password attempts spread across multiple accounts.",
        "feature.tarpit" => "Slow down suspicious incoming mail connections.",
        "feature.tasks" => "Let people create and manage tasks.",
        "feature.threat_feed" => "Block connections using threat intelligence feeds.",
        "feature.tls_rpt" => "Use TLS reporting for mail delivery problems.",
        "feature.token_binding" => "Require supported access tokens to be bound to their sender.",
        "feature.user_risk" => "Assess sign-in risk for use in conditional access policies.",
        "feature.windows_sso_unlock" => "Use Windows organization sign-in to unlock offline mail.",
        "meet.guest_access" => "Allow guests to request entry to eligible meetings.",
        "rbac.jit" => "Require eligible administrators to activate time-limited role assignments.",
        "sharing.defaults" => "Apply organization sharing defaults to calendar visibility.",
        _ => return None,
    })
}
