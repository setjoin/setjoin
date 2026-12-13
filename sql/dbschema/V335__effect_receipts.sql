-- #779. The owner applies the whole file in one transaction. Publish
-- receipt writers and their worker grants with the same version stamp.
LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;

DO $preflight$
BEGIN
    IF NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 334)
       OR (SELECT max(version) FROM public.schema_migrations) NOT IN (334, 335) THEN
        RAISE EXCEPTION 'V335 requires the V334 schema';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname=current_user AND
                   (rolsuper OR (rolname='setjoin_owner' AND NOT rolbypassrls)))
        OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname='setjoin_worker' AND
                        rolbypassrls AND NOT rolsuper AND pg_has_role(current_user,oid,'SET')
                        AND pg_has_role(current_user,oid,'USAGE')) THEN
        RAISE EXCEPTION 'V335 requires DDL authority and the dedicated worker role';
    END IF;
END;
$preflight$;

-- Restrict worker ownership transfers to this transaction. Keep any original
-- schema privilege unchanged and remove only a grant made by this migration.
SET LOCAL search_path = public, pg_catalog, pg_temp;
DO $worker_schema$
BEGIN
    IF NOT has_schema_privilege('setjoin_worker','public','CREATE') THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
        PERFORM set_config('setjoin.v335_create_grant','yes',true);
    ELSE
        PERFORM set_config('setjoin.v335_create_grant','no',true);
    END IF;
END;
$worker_schema$;

-- Source: sql/reducers/rust_identity_mfa_bootstrap_grant.sql
-- #334: frozen password-login bootstrap token/grant publication transaction.
CREATE OR REPLACE FUNCTION rust_identity_mfa_bootstrap_grant(
    p_user_id bigint,p_password_hash text,p_token_hash text,p_jti text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_capable boolean;
BEGIN
    PERFORM identity_auth_local_mint_fence(p_user_id);
    PERFORM 1 FROM users WHERE id=p_user_id AND enabled AND password_hash=p_password_hash;
    IF NOT FOUND THEN RETURN FALSE; END IF;
    SELECT COALESCE(u.totp_enabled,FALSE) OR EXISTS(SELECT 1 FROM passkey_credentials pc
        WHERE pc.user_id=u.id AND pc.revoked_at IS NULL AND pc.uv_capable)
        INTO v_capable FROM users u WHERE u.id=p_user_id;
    IF NOT v_capable THEN
        DELETE FROM mfa_reauth_step_ups WHERE user_id=p_user_id;
        INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,target_ref,proof_method,
            proving_factor_id,bound_factor_generation,token_scope,refresh_family_id,expires_at)
        SELECT p_token_hash,p_user_id,p_jti,'bootstrap.totp.enroll',NULL,'password',NULL,
            factor_generation,'mfa_pending',NULL,now()+interval '5 minutes' FROM users WHERE id=p_user_id;
    END IF;
    RETURN TRUE;
END;
$$;

-- Source: sql/reducers/rust_identity_mfa_mint.sql
-- #334: frozen MFA-completion mint transaction, independent of login's cycle.
CREATE OR REPLACE FUNCTION rust_identity_mfa_mint(
    p_user_id bigint,p_claims jsonb,p_token_hash bytea,p_expiry bigint,p_family uuid
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_stage text:='identity';v_hash text;v_hint text;
BEGIN
    IF p_claims->'identity_fence' IS NOT NULL AND p_claims->'identity_fence'<>'null'::jsonb THEN
        IF COALESCE((p_claims#>>'{identity_fence,source_id}')::bigint,0)<=0
           OR COALESCE((p_claims#>>'{identity_fence,source_generation}')::bigint,0)<=0
           OR COALESCE((p_claims#>>'{identity_fence,link_id}')::bigint,0)<=0
           OR COALESCE((p_claims#>>'{identity_fence,link_generation}')::bigint,0)<=0 THEN
            RETURN jsonb_build_object('status','identity_changed');
        END IF;
        PERFORM identity_auth_mint_fence(p_user_id,(p_claims#>>'{identity_fence,source_id}')::bigint,
            (p_claims#>>'{identity_fence,source_generation}')::bigint,(p_claims#>>'{identity_fence,link_id}')::bigint,
            (p_claims#>>'{identity_fence,link_generation}')::bigint);
    ELSE PERFORM identity_auth_local_mint_fence(p_user_id); END IF;
    v_stage:='credential';
    IF COALESCE(p_claims->>'credential_fence','')<>'' THEN
        SELECT password_hash INTO v_hash FROM users WHERE id=p_user_id AND enabled;
        IF NOT FOUND OR translate(rtrim(encode(digest(v_hash,'sha256'),'base64'),'='),'+/','-_')<>p_claims->>'credential_fence' THEN
            RETURN jsonb_build_object('status','credential_changed');
        END IF;
    END IF;

    -- SECURITY-REVOCATION-BEGIN: owner-approved security fix 2026-11-05.
    -- The identity/person fence serializes this check with session revocation.
    IF p_claims->>'typ'='mfa_pending' AND EXISTS(
        SELECT 1 FROM session_revocations WHERE user_id=p_user_id
        AND (expires_at IS NULL OR expires_at>now()) AND
        ((scope='jti' AND jti=COALESCE(p_claims->>'jti',''))
        OR (scope='family' AND family_id=COALESCE(p_claims->>'fam',''))
        OR (scope='all' AND (p_claims->>'iat' IS NULL OR to_timestamp((p_claims->>'iat')::double precision)<=not_before)))) THEN
        RETURN jsonb_build_object('status','revoked');
    END IF;
    -- SECURITY-REVOCATION-END

    v_stage:='store';
    INSERT INTO oauth_tokens(user_id,token_hash,token_type,expires_at,family_id)
        VALUES(p_user_id,p_token_hash,'refresh',now()+make_interval(secs=>p_expiry),p_family);
    RETURN jsonb_build_object('status','minted');
EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_hint=PG_EXCEPTION_HINT;
    RETURN jsonb_build_object('status',CASE WHEN v_stage='identity' THEN 'identity_changed' WHEN v_stage='credential' THEN 'credential_changed' ELSE 'store_failed' END,'sqlstate',SQLSTATE,'hint',v_hint);
END;
$$;

-- Source: sql/reducers/rust_identity_password_write.sql
-- #332 frozen password-change/reset transaction. Verified JWT identity supplies
-- p_user_id and p_email; credential/history proofs are rechecked under the fence.
-- Reset deliberately preserves Go's flag/history behavior (no redesign).
CREATE OR REPLACE FUNCTION rust_identity_password_write(
    p_user_id bigint, p_email text, p_old_hash text, p_history jsonb,
    p_new_hash text, p_history_depth integer, p_reset boolean
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
    v_target bigint;
    v_hash text;
    v_history jsonb;
    v_phase text:='fence';
BEGIN
    BEGIN
        PERFORM identity_auth_local_mint_fence(p_user_id);
        v_phase:='write';
        IF NOT p_reset THEN
            -- Owner-approved security fix 2026-11-05 (#490): the credential row is
            -- keyed on the verified JWT uid (like history and revocation), never
            -- on the signed email, which can be stale or address another row.
            SELECT id,password_hash INTO v_target,v_hash FROM users WHERE id=p_user_id FOR UPDATE;
            IF NOT FOUND OR v_hash<>p_old_hash THEN RETURN jsonb_build_object('status','invalid-current'); END IF;
            SELECT COALESCE(jsonb_agg(password_hash),'[]') INTO v_history
              FROM (SELECT password_hash FROM password_history WHERE user_id=p_user_id ORDER BY created_at DESC LIMIT p_history_depth) h;
            IF v_history<>p_history THEN RETURN jsonb_build_object('status','retry'); END IF;
            UPDATE users SET password_hash=p_new_hash,must_change_password=false WHERE id=v_target;
            IF NOT FOUND THEN RETURN jsonb_build_object('status','internal'); END IF;
            -- Ignored history errors abort Go's tx, then surface as revocation failure.
            v_phase:='revoke';
            INSERT INTO password_history(user_id,password_hash) VALUES(p_user_id,p_new_hash);
            DELETE FROM password_history WHERE user_id=p_user_id AND id NOT IN
                (SELECT id FROM password_history WHERE user_id=p_user_id ORDER BY created_at DESC LIMIT p_history_depth);
        ELSE
            UPDATE users SET password_hash=p_new_hash WHERE id=p_user_id;
        END IF;
        v_phase:='revoke';
        PERFORM revoke_user_sessions(p_user_id,'all','credential_change',NULL,NULL,NULL);
        RETURN jsonb_build_object('status','ok');
    EXCEPTION WHEN OTHERS THEN
        -- The exception subtransaction rolls back EVERY credential/revocation effect.
        RETURN jsonb_build_object('status',CASE v_phase WHEN 'fence' THEN 'fence-failed' WHEN 'revoke' THEN 'revoke-failed' ELSE 'internal' END);
    END;
END;
$$;

-- Source: sql/reducers/rust_identity_refresh.sql
-- #332 frozen RefreshTokens (rotation grace hardened by #490). Read a mint proposal, then re-derive it under the
-- SAME person/row fences at the write seam. A changed proposal retries without
-- writing. Rust signs outside SQL; no stale proposal may publish an anchor.
CREATE OR REPLACE FUNCTION rust_identity_refresh(
    p_user_id bigint, p_hash bytea, p_claim_family text,
    p_expected jsonb, p_new_hash bytea, p_expiry_seconds bigint, p_new_family uuid
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
    v_parent oauth_tokens%ROWTYPE;
    v_tip oauth_tokens%ROWTYPE;
    v_user users%ROWTYPE;
    v_admin boolean;
    v_guest boolean;
    v_context jsonb;
BEGIN
    PERFORM identity_auth_person_fence(p_user_id);
    SELECT * INTO v_parent FROM oauth_tokens WHERE token_hash=p_hash FOR UPDATE;
    IF NOT FOUND THEN
        IF EXISTS(SELECT 1 FROM oauth_tokens WHERE user_id=p_user_id AND previous_token_hash=p_hash AND revoked_at IS NULL) THEN
            PERFORM revoke_user_sessions(p_user_id,'all','token_revoke_all',NULL,NULL,NULL);
        END IF;
        RETURN jsonb_build_object('status','denied');
    END IF;
    IF v_parent.user_id<>p_user_id THEN
        -- Exact signed-token hash is the authority for this corruption fence.
        UPDATE oauth_tokens SET revoked_at=COALESCE(revoked_at,statement_timestamp())
         WHERE token_hash=p_hash AND user_id=v_parent.user_id;
        RETURN jsonb_build_object('status','denied');
    END IF;
    IF NOT identity_transition_admission_allowed(p_user_id) THEN
        RETURN jsonb_build_object('status','denied');
    END IF;
    v_tip:=v_parent;
    IF v_parent.rotated_at IS NOT NULL THEN
        -- Owner-approved security fix 2026-11-05 (#490): the 30 s rotation grace
        -- never admits a revoked or expired rotated parent.
        IF v_parent.revoked_at IS NOT NULL OR v_parent.expires_at<clock_timestamp() THEN
            RETURN jsonb_build_object('status','denied');
        END IF;
        IF clock_timestamp()-v_parent.rotated_at<=interval '30 seconds' THEN
            SELECT * INTO v_tip FROM oauth_tokens
             WHERE family_id::text=p_claim_family AND rotated_at IS NULL
               AND revoked_at IS NULL AND expires_at>now()
             ORDER BY id DESC LIMIT 1 FOR UPDATE;
            IF FOUND AND v_tip.user_id<>p_user_id THEN
                RETURN jsonb_build_object('status','denied');
            END IF;
            IF NOT FOUND THEN v_tip.id:=NULL; END IF;
        ELSE v_tip.id:=NULL;
        END IF;
        IF v_tip.id IS NULL THEN
            PERFORM revoke_user_sessions(p_user_id,'all','token_revoke_all',NULL,NULL,NULL);
            RETURN jsonb_build_object('status','denied');
        END IF;
    ELSIF v_parent.revoked_at IS NOT NULL OR v_parent.expires_at<clock_timestamp() THEN
        RETURN jsonb_build_object('status','denied');
    END IF;
    SELECT * INTO v_user FROM users WHERE id=p_user_id;
    IF NOT FOUND THEN RETURN jsonb_build_object('status','denied'); END IF;
    v_guest:=is_guest_account(p_user_id);
    SELECT EXISTS(SELECT 1 FROM admin_role_assignments WHERE user_id=p_user_id AND (expires_at IS NULL OR expires_at>now())) INTO v_admin;
    IF NOT v_user.enabled THEN
        PERFORM revoke_user_sessions(p_user_id,'all','token_revoke_all',NULL,NULL,NULL);
        RETURN jsonb_build_object('status','denied');
    END IF;
    v_context:=jsonb_build_object('status','mint','user',p_user_id,'email',v_user.email,
        'admin',v_admin,'guest',v_guest,'parent',encode(v_tip.token_hash,'hex'),'family',v_tip.family_id);
    IF p_expected IS NULL THEN RETURN v_context; END IF;
    IF p_expected<>v_context THEN RETURN jsonb_build_object('status','retry'); END IF;
    UPDATE oauth_tokens SET rotated_at=now() WHERE user_id=p_user_id AND token_hash=v_tip.token_hash;
    INSERT INTO oauth_tokens(user_id,token_hash,token_type,previous_token_hash,expires_at,family_id)
    VALUES(p_user_id,p_new_hash,'refresh',v_tip.token_hash,now()+make_interval(secs=>p_expiry_seconds),COALESCE(v_tip.family_id,p_new_family));
    RETURN v_context;
END;
$$;

-- Source: sql/reducers/rust_identity_rp_link_begin.sql
-- Commit the identity change and its audit together.
CREATE OR REPLACE FUNCTION rust_identity_rp_link_begin(
    p_user_id bigint,p_flow uuid,p_jti text,p_hash bytea,p_provider_key text,p_expiry bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_result jsonb;
BEGIN
    v_result:=identity_auth_link_elevation_begin(p_user_id,p_flow,p_jti,p_hash,'oidc',p_provider_key,to_timestamp(p_expiry));
    RETURN v_result;
END;
$$;

-- Source: sql/reducers/rust_identity_rp_link_finish.sql
-- #340: frozen authorized link, exact-provider mapping and normalized
-- entitlement reconciliation share one transaction; failure rolls it all back.
CREATE OR REPLACE FUNCTION rust_identity_rp_link_finish(
    p_user_id bigint,p_provider text,p_subject text,p_provider_key text,
    p_flow uuid,p_hash bytea,p_groups jsonb,p_mappings jsonb,p_allow_super boolean
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_stage text:='link';v_result jsonb;v_hint text;
BEGIN
    PERFORM identity_auth_link_authorized(p_user_id,p_user_id,'oidc',p_provider,p_subject,p_provider_key,
        'authenticated federated account linking',p_flow,p_hash);
    v_stage:='mapping';
    PERFORM rust_identity_rp_map(p_user_id,p_provider_key,p_groups,p_mappings,p_allow_super);
    v_stage:='normalized';
    v_result:=identity_entitlements_reconcile_sso(p_user_id,p_provider_key);
    IF NOT COALESCE((v_result->>'reconciled')::boolean,false) THEN
        RAISE EXCEPTION 'normalized SSO entitlement reconciliation refused' USING ERRCODE='BZ230',HINT='{"type":"identity_subject_conflict"}';
    END IF;
    RETURN jsonb_build_object('status','linked');
EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_hint=PG_EXCEPTION_HINT;
    RETURN jsonb_build_object('status',v_stage||'_failed','sqlstate',SQLSTATE,'hint',v_hint);
END;
$$;

-- Source: sql/reducers/rust_identity_rp_mint.sql
-- #340: exact Go local/normalized SSO mint fence and refresh anchor. All
-- principal/fence values come from the verified external assertion's resolution.
CREATE OR REPLACE FUNCTION rust_identity_rp_mint(
    p_user_id bigint,p_fence jsonb,p_hash bytea,p_expiry bigint,p_family uuid
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_stage text:='identity';v_hint text;
BEGIN
    IF p_fence IS NOT NULL AND p_fence<>'null'::jsonb THEN
        PERFORM identity_auth_mint_fence(p_user_id,(p_fence->>'source_id')::bigint,
            (p_fence->>'source_generation')::bigint,(p_fence->>'link_id')::bigint,(p_fence->>'link_generation')::bigint);
    ELSE
        PERFORM identity_auth_local_mint_fence(p_user_id);
    END IF;
    v_stage:='store';
    INSERT INTO oauth_tokens(user_id,token_hash,token_type,expires_at,family_id)
    VALUES(p_user_id,p_hash,'refresh',now()+make_interval(secs=>p_expiry),p_family);
    RETURN jsonb_build_object('status','minted');
EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_hint=PG_EXCEPTION_HINT;
    RETURN jsonb_build_object('status',v_stage||'_failed','sqlstate',SQLSTATE,'hint',v_hint);
END;
$$;

-- Source: sql/reducers/rust_identity_saml_link_begin.sql
-- Commit the identity change and its audit together.
CREATE OR REPLACE FUNCTION rust_identity_saml_link_begin(
    p_user_id bigint,p_flow uuid,p_jti text,p_hash bytea,p_provider_key text,p_expiry bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_result jsonb;
BEGIN
    v_result:=identity_auth_link_elevation_begin(
        p_user_id,p_flow,p_jti,p_hash,'saml',p_provider_key,to_timestamp(p_expiry)
    );
    RETURN v_result;
END;
$$;

-- Source: sql/reducers/rust_identity_saml_link_finish.sql
-- #546: the SAML counterpart of rust_identity_rp_link_finish. The authorized
-- link (one-use V171 elevation bound to the live session), exact-provider group
-- mapping and normalized entitlement reconciliation share one transaction.
-- The subject is the verified assertion's NameID and the provider is the
-- registration's IdP entity ID; never an address.
CREATE OR REPLACE FUNCTION rust_identity_saml_link_finish(
    p_user_id bigint,p_provider text,p_subject text,p_provider_key text,
    p_flow uuid,p_hash bytea,p_groups jsonb,p_mappings jsonb,p_allow_super boolean
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_stage text:='link';v_result jsonb;v_hint text;
BEGIN
    PERFORM identity_auth_link_authorized(p_user_id,p_user_id,'saml',p_provider,p_subject,p_provider_key,
        'authenticated federated account linking',p_flow,p_hash);
    v_stage:='mapping';
    PERFORM rust_identity_rp_map(p_user_id,p_provider_key,p_groups,p_mappings,p_allow_super);
    v_stage:='normalized';
    v_result:=identity_entitlements_reconcile_sso(p_user_id,p_provider_key);
    IF NOT COALESCE((v_result->>'reconciled')::boolean,false) THEN
        RAISE EXCEPTION 'normalized SSO entitlement reconciliation refused' USING ERRCODE='BZ230',HINT='{"type":"identity_subject_conflict"}';
    END IF;
    RETURN jsonb_build_object('status','linked');
EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_hint=PG_EXCEPTION_HINT;
    RETURN jsonb_build_object('status',v_stage||'_failed','sqlstate',SQLSTATE,'hint',v_hint);
END;
$$;

-- Source: sql/reducers/rust_identity_totp_bootstrap_confirm.sql
-- #334: one Go caller-owned transaction: promote, consume, audit and refresh anchor.
DROP FUNCTION IF EXISTS rust_identity_totp_bootstrap_confirm(bigint,jsonb,text,text,text,bytea,bigint,uuid);
CREATE OR REPLACE FUNCTION rust_identity_totp_bootstrap_confirm(
    p_user_id bigint,p_claims jsonb,p_token_hash text,p_enrollment text,p_ip text,
    p_refresh_hash bytea,p_expiry bigint,p_family uuid,p_counter bigint,p_secret_hash bytea
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_grant mfa_reauth_step_ups%ROWTYPE;v_secret text;v_live boolean;v_stage text:='confirm';
    v_jti text:=COALESCE(p_claims->>'jti','');
BEGIN
    -- bootstrap_read already holds the fences and checked policy/revocation.
    -- Repeating policy here would add a check that frozen Go never performs.
    SELECT * INTO v_grant FROM mfa_reauth_step_ups WHERE token_hash=p_token_hash AND user_id=p_user_id
        AND session_jti=v_jti AND target_ref=p_enrollment AND operation='bootstrap.totp.enroll'
        AND token_scope='mfa_pending' AND refresh_family_id IS NULL AND expires_at>now()
        AND bound_factor_generation=(SELECT factor_generation FROM users WHERE id=p_user_id);
    IF NOT FOUND THEN RETURN jsonb_build_object('status','confirm_failed'); END IF;
    v_live:=TRUE;
    IF v_grant.proof_method='totp' THEN SELECT COALESCE(totp_enabled,FALSE) INTO v_live FROM users WHERE id=p_user_id;
    ELSIF v_grant.proof_method='webauthn_uv' THEN
        SELECT EXISTS(SELECT 1 FROM passkey_credentials WHERE id=v_grant.proving_factor_id AND user_id=p_user_id AND revoked_at IS NULL) INTO v_live;
    END IF;
    IF NOT v_live THEN RETURN jsonb_build_object('status','reauth_binding'); END IF;
    PERFORM 1 FROM users WHERE id=p_user_id AND enabled AND NOT COALESCE(totp_enabled,FALSE);
    IF NOT FOUND THEN RETURN jsonb_build_object('status','state_changed'); END IF;
    SELECT pgp_sym_decrypt(secret_enc::bytea,current_setting('app.encryption_key')) INTO v_secret
        FROM totp_pending_enrollments WHERE id=p_enrollment::uuid AND user_id=p_user_id AND staged_by_jti=v_jti AND expires_at>now();
    IF NOT FOUND THEN RETURN jsonb_build_object('status','confirm_failed'); END IF;
    DELETE FROM mfa_reauth_step_ups WHERE token_hash=p_token_hash AND user_id=p_user_id
        AND session_jti=v_jti AND target_ref=p_enrollment AND operation='bootstrap.totp.enroll'
        AND token_scope='mfa_pending' AND refresh_family_id IS NULL AND expires_at>now()
        AND bound_factor_generation=(SELECT factor_generation FROM users WHERE id=p_user_id);
    IF NOT FOUND THEN RETURN jsonb_build_object('status','confirm_failed'); END IF;
    UPDATE users SET totp_secret_enc=pgp_sym_encrypt(v_secret,current_setting('app.encryption_key')),
        totp_enabled=TRUE,totp_enabled_at=clock_timestamp(),last_totp_used_at=clock_timestamp(),
        totp_failed_attempts=0,totp_locked_until=NULL,factor_generation=factor_generation+1
        WHERE id=p_user_id AND enabled AND NOT COALESCE(totp_enabled,FALSE);
    IF p_counter IS NULL OR p_counter<0 OR octet_length(p_secret_hash) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'verified TOTP counter binding missing' USING ERRCODE='22023';
    END IF;
    INSERT INTO totp_counter_claims(user_id,secret_hash,last_counter) VALUES(p_user_id,p_secret_hash,p_counter)
        ON CONFLICT(user_id) DO UPDATE SET secret_hash=EXCLUDED.secret_hash,last_counter=EXCLUDED.last_counter
        WHERE totp_counter_claims.user_id=p_user_id;
    DELETE FROM totp_pending_enrollments WHERE id=p_enrollment::uuid AND user_id=p_user_id;
    INSERT INTO admin_audit_log(user_id,ip,action,target_type,target_id)
        VALUES(p_user_id,NULLIF(p_ip,'')::inet,'totp_confirmed','user',p_user_id);
    v_stage:='store';
    INSERT INTO oauth_tokens(user_id,token_hash,token_type,expires_at,family_id)
        VALUES(p_user_id,p_refresh_hash,'refresh',now()+make_interval(secs=>p_expiry),p_family);
    RETURN jsonb_build_object('status','minted');
EXCEPTION WHEN OTHERS THEN RETURN jsonb_build_object('status',CASE WHEN v_stage='store' THEN 'store_failed' ELSE 'confirm_failed' END);
END;
$$;

-- Source: sql/reducers/rust_identity_unlink.sql
-- Commit the identity change and its audit together.
CREATE OR REPLACE FUNCTION rust_identity_unlink(
    p_actor bigint,p_link_id bigint,p_reason text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_result jsonb;
BEGIN
    v_result:=identity_auth_unlink(p_actor,p_link_id,p_reason);
    RETURN v_result;
END;
$$;

-- MAM commands (#779) run on the app role under FORCE RLS.
-- Source: sql/reducers/rust_mam_notify.sql
-- Preserve the compact wire payload and distinguish a rejected notification
-- from a failed policy/event statement without exposing database diagnostics.
CREATE OR REPLACE FUNCTION public.rust_mam_notify(p_device_id bigint, p_version bigint, p_action text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    -- Empty global/group maps have no DML to enforce the writer policy.
    IF NOT public.drive_has_admin_perm(NULLIF(current_setting('app.current_user_id', true), '')::bigint,
                                       'mam.write') THEN
        RAISE EXCEPTION 'MAM write required' USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
    END IF;
    BEGIN
        PERFORM pg_catalog.pg_notify('device_policy',
            format('{"device_id":%s,"version":%s,"action":%s}', p_device_id, p_version, to_json(p_action)));
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'MAM policy notification failed'
            USING ERRCODE = SQLSTATE, HINT = '{"type":"mam_notify_failed"}';
    END;
END;
$$;

ALTER FUNCTION public.rust_mam_notify(bigint,bigint,text) OWNER TO setjoin_owner;
REVOKE ALL ON FUNCTION public.rust_mam_notify(bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rust_mam_notify(bigint,bigint,text) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rust_mam_device_reachable.sql
-- The adapter binds the live scope. A zero scope requires a global grant:
-- FORCE RLS on devices/users deliberately hides other owners from the app.
CREATE OR REPLACE FUNCTION public.rust_mam_device_reachable(p_device_id bigint, p_domain_scope bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT p_device_id IS NOT NULL AND CASE WHEN p_domain_scope = 0 THEN
        public.admin_org_wide_grant(NULLIF(current_setting('app.current_user_id', true), '')::bigint,
                                    ARRAY['mam.write'])
    ELSE EXISTS (
        SELECT 1 FROM public.devices dev JOIN public.users u ON u.id = dev.user_id
        WHERE dev.id = p_device_id AND u.domain_id = p_domain_scope
          AND public.admin_can_reach_perm(NULLIF(current_setting('app.current_user_id', true), '')::bigint,
                                          dev.user_id, ARRAY['mam.write'])
    ) END;
$$;

ALTER FUNCTION public.rust_mam_device_reachable(bigint,bigint) OWNER TO setjoin_owner;
REVOKE ALL ON FUNCTION public.rust_mam_device_reachable(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rust_mam_device_reachable(bigint,bigint) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rust_mam_global_policy_set.sql
-- Global MAM policy upsert transaction (#217). PostgreSQL's UNIQUE(device_id, policy_key)
-- treats NULL device_id values as distinct, so a plain ON CONFLICT inserts duplicate
-- global rows. Serialize per key in deterministic order with an advisory xact lock and
-- UPDATE-then-INSERT so global policy keys never duplicate.
CREATE OR REPLACE FUNCTION public.rust_mam_global_policy_set(p_policies jsonb)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_key text; v_value text; v_count bigint;
BEGIN
 FOR v_key, v_value IN
  SELECT key, value FROM jsonb_each_text(COALESCE(p_policies,'{}'::jsonb)) ORDER BY hashtext(key), key
 LOOP
  PERFORM pg_advisory_xact_lock(hashtext('mam_global_policy'), hashtext(v_key));
  UPDATE device_policy
     SET policy_value = v_value,
         updated_at = now()
   WHERE device_id IS NULL
     AND policy_key = v_key;
  IF NOT FOUND THEN
   INSERT INTO device_policy(device_id,policy_key,policy_value,updated_at)
   VALUES(NULL,v_key,v_value,now());
  END IF;
 END LOOP;
 SELECT count(*) INTO v_count FROM device_policy WHERE device_id IS NULL;
 PERFORM public.rust_mam_notify(0, v_count, 'policy_updated');
 RETURN v_count;
END;
$$;

ALTER FUNCTION public.rust_mam_global_policy_set(jsonb) OWNER TO setjoin_owner;
REVOKE ALL ON FUNCTION public.rust_mam_global_policy_set(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rust_mam_global_policy_set(jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rust_mam_group_policy_set.sql
-- Group/global policy configuration is organization-wide under mam.write.
CREATE OR REPLACE FUNCTION public.rust_mam_group_policy_set(p_group_type text, p_group_id bigint, p_policies jsonb)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    INSERT INTO public.device_policy_groups(policy_key, policy_value, group_type, group_id, updated_at)
    SELECT key, value, p_group_type, p_group_id, now()
      FROM jsonb_each_text(COALESCE(p_policies, '{}'::jsonb))
    ON CONFLICT (policy_key, group_type, group_id) DO UPDATE
        SET policy_value = EXCLUDED.policy_value, updated_at = now();

    PERFORM public.rust_mam_notify(0, 0, 'group_policy_updated');
    RETURN true;
END;
$$;

ALTER FUNCTION public.rust_mam_group_policy_set(text,bigint,jsonb) OWNER TO setjoin_owner;
REVOKE ALL ON FUNCTION public.rust_mam_group_policy_set(text,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rust_mam_group_policy_set(text,bigint,jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rust_mam_group_policy_delete.sql
CREATE OR REPLACE FUNCTION public.rust_mam_group_policy_delete(p_group_type text, p_group_id bigint, p_key text)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    DELETE FROM public.device_policy_groups
     WHERE group_type = p_group_type AND group_id = p_group_id AND policy_key = p_key;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.rust_mam_notify(0, 0, 'group_policy_updated');
    RETURN true;
END;
$$;

ALTER FUNCTION public.rust_mam_group_policy_delete(text,bigint,text) OWNER TO setjoin_owner;
REVOKE ALL ON FUNCTION public.rust_mam_group_policy_delete(text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rust_mam_group_policy_delete(text,bigint,text) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rust_mam_device_policy_set.sql
CREATE OR REPLACE FUNCTION public.rust_mam_device_policy_set(p_device_id bigint, p_domain_scope bigint, p_policies jsonb)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_key text;
    v_value text;
BEGIN
    FOR v_key, v_value IN SELECT key, value FROM jsonb_each_text(COALESCE(p_policies, '{}'::jsonb)) LOOP
        INSERT INTO public.device_policy(device_id, policy_key, policy_value, updated_at)
        SELECT p_device_id, v_key, v_value, now()
         WHERE public.rust_mam_device_reachable(p_device_id, p_domain_scope)
        ON CONFLICT (device_id, policy_key) DO UPDATE
            SET policy_value = EXCLUDED.policy_value, updated_at = now();
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Device not found' USING ERRCODE = 'BZ081', HINT = '{"type":"not_found"}';
        END IF;
    END LOOP;

    -- Always recheck reach, including for empty maps. Losing it after the
    -- final key must abort the map, not commit a false result.
    INSERT INTO public.device_events(device_id, event_type, severity, details, occurred_at)
    SELECT p_device_id, 'policy_applied', 'info',
           jsonb_build_object('source', 'admin', 'keys', p_policies), clock_timestamp()
     WHERE public.rust_mam_device_reachable(p_device_id, p_domain_scope);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Device not found' USING ERRCODE = 'BZ081', HINT = '{"type":"not_found"}';
    END IF;
    PERFORM public.rust_mam_notify(p_device_id, 0, 'policy_updated');
    RETURN true;
END;
$$;

ALTER FUNCTION public.rust_mam_device_policy_set(bigint,bigint,jsonb) OWNER TO setjoin_owner;
REVOKE ALL ON FUNCTION public.rust_mam_device_policy_set(bigint,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rust_mam_device_policy_set(bigint,bigint,jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rust_mam_device_policy_delete.sql
CREATE OR REPLACE FUNCTION public.rust_mam_device_policy_delete(p_device_id bigint, p_key text, p_domain_scope bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    DELETE FROM public.device_policy
     WHERE device_id = p_device_id AND policy_key = p_key
       AND public.rust_mam_device_reachable(device_id, p_domain_scope);
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.rust_mam_notify(p_device_id, 0, 'policy_updated');
    RETURN true;
END;
$$;

ALTER FUNCTION public.rust_mam_device_policy_delete(bigint,text,bigint) OWNER TO setjoin_owner;
REVOKE ALL ON FUNCTION public.rust_mam_device_policy_delete(bigint,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rust_mam_device_policy_delete(bigint,text,bigint) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rust_mam_device_event.sql
-- Lock/unlock are evidence-only actions. Derive the complete event here.
CREATE OR REPLACE FUNCTION public.rust_mam_device_event(p_device_id bigint, p_domain_scope bigint, p_lock boolean)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_event text := CASE WHEN p_lock THEN 'device_locked' ELSE 'device_unlocked' END;
BEGIN
    INSERT INTO public.device_events(device_id, event_type, severity, details, occurred_at)
    SELECT p_device_id, v_event, CASE WHEN p_lock THEN 'warn' ELSE 'info' END,
           CASE WHEN p_lock THEN '{"locked_by":"admin"}'::jsonb ELSE '{"unlocked_by":"admin"}'::jsonb END,
           clock_timestamp()
     WHERE p_lock IS NOT NULL AND public.rust_mam_device_reachable(p_device_id, p_domain_scope);
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.rust_mam_notify(p_device_id, 0, v_event);
    RETURN true;
END;
$$;

ALTER FUNCTION public.rust_mam_device_event(bigint,bigint,boolean) OWNER TO setjoin_owner;
REVOKE ALL ON FUNCTION public.rust_mam_device_event(bigint,bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rust_mam_device_event(bigint,bigint,boolean) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/smtp_outbound_settle.sql
-- Only the outbound worker can report a remote DATA acceptance. The queue
-- supplies the envelope. One bit per recipient preserves order and duplicates.
-- audit: EXEMPT internal SMTP transport settlement emits message_trace
CREATE OR REPLACE FUNCTION public.smtp_outbound_settle(
  p_queue_id bigint,
  p_mailbox_id bigint,
  p_attempt integer,
  p_claim text,
  p_accepted boolean[],
  p_first_host text,
  p_error text
) RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_queue record;
  v_operation uuid;
  v_attempt integer;
  v_total integer;
  v_delivered integer;
  v_first text;
  v_remaining text[];
  v_status text;
BEGIN
  -- The UPDATE that claimed this row returned its new xmin. A concurrent
  -- settlement, operator transition or recovery invalidates that claim.
  -- If claiming failed before SMTP began, only the original due version
  -- may be deferred, and it cannot carry any accepted recipients.
  SELECT q.status, q.rcpt_addrs, q.message_id, q.from_addr
    INTO v_queue FROM public.outbound_queue q
   WHERE q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND q.attempt_count = p_attempt AND q.xmin::text = p_claim
     AND (q.status = 'sending' OR
          (q.status IN ('pending', 'deferred') AND q.next_attempt_at <= now()
           AND NOT (true = ANY(p_accepted))))
   FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;

  v_total := cardinality(v_queue.rcpt_addrs);
  IF cardinality(p_accepted) IS DISTINCT FROM v_total OR
     (v_total > 0 AND (array_ndims(p_accepted) <> 1 OR array_lower(p_accepted,1) <> 1)) THEN
    RAISE EXCEPTION 'Invalid SMTP settlement shape'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
  IF array_position(p_accepted,NULL) IS NOT NULL OR
     ((true = ANY(p_accepted)) <> (coalesce(p_first_host,'') <> '')) OR
     ((v_total = 0 OR false = ANY(p_accepted)) <> (coalesce(p_error,'') <> '')) THEN
    RAISE EXCEPTION 'Invalid SMTP settlement'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;

  SELECT count(*) FILTER (WHERE accepted),
         (array_agg(address ORDER BY ordinal) FILTER (WHERE accepted))[1],
         array_agg(address ORDER BY ordinal) FILTER (WHERE NOT accepted)
    INTO v_delivered, v_first, v_remaining
    FROM unnest(v_queue.rcpt_addrs, p_accepted) WITH ORDINALITY AS r(address, accepted, ordinal);
  v_attempt := p_attempt + 1;
  v_status := CASE WHEN v_delivered > 0 AND v_delivered = v_total THEN 'delivered'
                   WHEN v_attempt >= 20 THEN 'bounced' ELSE 'deferred' END;

  UPDATE public.outbound_queue q
     SET status = v_status, attempt_count = v_attempt,
         rcpt_addrs = coalesce(v_remaining, q.rcpt_addrs),
         delivered_at = CASE WHEN v_status = 'delivered' THEN now() END,
         last_error = p_error,
         next_attempt_at = CASE WHEN v_status = 'delivered' THEN q.next_attempt_at
           ELSE now() + make_interval(mins => CASE WHEN v_attempt >= 10 THEN 1440
                     WHEN v_attempt >= 5 THEN 240 WHEN v_attempt >= 2 THEN 15 ELSE 1 END) END
   WHERE q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND q.status = v_queue.status AND q.attempt_count = p_attempt AND q.xmin::text = p_claim;
  IF NOT FOUND THEN RETURN NULL; END IF;

  IF v_status = 'bounced' AND coalesce(v_remaining[1],'') <> '' THEN
    INSERT INTO public.message_trace(message_id, event, from_addr, rcpt_addr, details)
    VALUES (v_queue.message_id, 'bounced', v_queue.from_addr, v_remaining[1],
            jsonb_build_object('error', p_error));
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Missing SMTP bounce trace'
        USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
    END IF;
  END IF;

  IF v_delivered = 0 THEN RETURN NULL; END IF;

  INSERT INTO public.message_trace(message_id, event, from_addr, rcpt_addr, remote_host, details)
  VALUES (v_queue.message_id, 'delivered', v_queue.from_addr, v_first, p_first_host,
          jsonb_build_object('delivered', v_delivered, 'total', v_total));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing SMTP delivery trace'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
  v_operation := substr(encode(sha256(convert_to(
      format('setjoin-smtp-outbound:%s:%s:%s', p_queue_id, v_attempt, p_claim),
      'UTF8')), 'hex'), 1, 32)::uuid;
  INSERT INTO public.rust_operation_receipts(operation_id, family, command)
  VALUES (v_operation, 'smtp', 'outbound');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing SMTP settlement receipt'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
  RETURN v_operation;
END $$;

ALTER FUNCTION public.smtp_outbound_settle(bigint,bigint,integer,text,boolean[],text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.smtp_outbound_settle(bigint,bigint,integer,text,boolean[],text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.smtp_outbound_settle(bigint,bigint,integer,text,boolean[],text,text) TO setjoin_worker;

-- Source: sql/reducers/rust_chat_classify_channel.sql
-- The worker receives the verified administrator's id. Serialize presets with
-- other channel changes and keep the granting rows locked through the audit.
CREATE OR REPLACE FUNCTION public.rust_chat_classify_channel(
    p_actor bigint, p_channel_id bigint, p_classification text, p_retention_days integer, p_worm_mode text
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_classification text;
    v_channel_id bigint;
BEGIN
    IF NOT public.rls_caller_is_privileged() OR p_actor IS NULL OR p_actor <= 0 THEN
        RAISE EXCEPTION 'chat compliance authority required'
            USING ERRCODE = '42501', HINT = '{"type":"forbidden"}';
    END IF;

    SELECT classification INTO v_classification
      FROM public.chat_channels WHERE id = p_channel_id FOR UPDATE;
    IF NOT FOUND OR v_classification IS DISTINCT FROM 'regular'
       OR p_classification IS DISTINCT FROM 'gxp'
       OR p_retention_days IS NULL OR p_retention_days <= 0
       OR p_worm_mode IS NULL OR p_worm_mode NOT IN ('governance', 'compliance') THEN
        RAISE EXCEPTION 'invalid chat classification transition'
            USING ERRCODE = 'BZ195', HINT = '{"type":"invalidArguments"}';
    END IF;

    UPDATE public.chat_channels
       SET retention_days = p_retention_days, worm_mode = p_worm_mode
     WHERE id = p_channel_id AND classification = 'regular'
       AND EXISTS (
           SELECT 1
             FROM public.admin_role_assignments ra
             JOIN public.admin_role_groups rg ON rg.id = ra.role_group_id
             JOIN public.users u ON u.id = ra.user_id AND u.enabled
            WHERE ra.user_id = p_actor AND 'chat.compliance_manage' = ANY(rg.permissions)
              AND (ra.expires_at IS NULL OR ra.expires_at > now())
              AND public.admin_assignment_active(ra.eligible, ra.activated_until)
              FOR SHARE OF ra, rg, u
       )
    RETURNING id INTO v_channel_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'chat compliance authority required'
            USING ERRCODE = '42501', HINT = '{"type":"forbidden"}';
    END IF;

    -- The existing transition enforces the feature switch and federation
    -- restriction, appends the channel audit and retains attachment chunks.
    PERFORM public.chat_channel_set_classification(p_actor, v_channel_id, p_classification);
    RETURN v_channel_id;
END;
$$;

REVOKE ALL ON FUNCTION public.rust_chat_classify_channel(bigint, bigint, text, integer, text) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        REVOKE EXECUTE ON FUNCTION public.rust_chat_classify_channel(bigint, bigint, text, integer, text) FROM setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.rust_chat_classify_channel(bigint, bigint, text, integer, text) TO setjoin_worker;
    END IF;
END;
$$;

-- Source: sql/reducers/agent_pending_action_claim_and_execute.sql
-- ── 4. Atomic claim + live re-evaluation + savepoint domain execution ────────
CREATE OR REPLACE FUNCTION agent_pending_action_claim_and_execute(
  p_user_id BIGINT,
  p_action_id UUID,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_user_enabled BOOLEAN;
  v_user_email TEXT;
  v_user_name TEXT;
  v_act public.agent_pending_actions%ROWTYPE;
  v_cur_status TEXT;
  v_cur_expired BOOLEAN;
  v_grant public.agent_grants%ROWTYPE;
  v_policy public.agent_org_policies%ROWTYPE;
  v_cancel_reason TEXT := NULL;
  v_grant_guc TEXT := NULLIF(current_setting('app.current_agent_grant_id', TRUE), '');
  v_grant_txt TEXT;
  v_primary_mb BIGINT;
  v_mb_id BIGINT;
  v_mb_row public.mailboxes%ROWTYPE;
  v_is_owner BOOLEAN := FALSE;
  v_payload JSONB;
  v_final_status TEXT := 'executed';
  v_result_summary JSONB := '{}'::JSONB;
  v_error_detail TEXT := NULL;
  v_imip_payload JSONB := NULL;
  v_operation_id UUID;
  v_err_state TEXT;
  v_err_msg TEXT;
  v_err_hint TEXT;
BEGIN
  IF p_user_id IS NULL OR p_user_id <= 0 THEN
    RAISE EXCEPTION 'agent access unavailable'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;
  IF NOT v_enabled THEN
    RAISE EXCEPTION 'agent access is disabled'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  SELECT enabled, email, display_name
    INTO v_user_enabled, v_user_email, v_user_name
    FROM public.users
   WHERE id = p_user_id;
  IF v_user_enabled IS DISTINCT FROM TRUE OR public.is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'user cannot approve agent actions'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  -- Atomic single-use claim: concurrent calls serialize on the row lock,
  -- and at most one transitions status from 'pending' -> 'executing'.
  UPDATE public.agent_pending_actions
     SET status = 'executing',
         decided_at = now()
   WHERE id = p_action_id
     AND user_id = p_user_id
     AND status = 'pending'
     AND expires_at > now()
   RETURNING * INTO v_act;

  IF NOT FOUND THEN
    SELECT status, (expires_at <= now())
      INTO v_cur_status, v_cur_expired
      FROM public.agent_pending_actions
     WHERE id = p_action_id
       AND user_id = p_user_id;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;
    IF v_cur_status = 'pending' AND v_cur_expired THEN
      UPDATE public.agent_pending_actions
         SET status = 'expired',
             decided_at = COALESCE(decided_at, now())
       WHERE id = p_action_id AND user_id = p_user_id AND status = 'pending';
      RETURN jsonb_build_object('status', 'expired', 'actionStatus', 'expired');
    END IF;
    RETURN jsonb_build_object('status', 'conflict', 'actionStatus', v_cur_status);
  END IF;

  v_grant_txt := COALESCE(v_grant_guc, v_act.agent_grant_id::TEXT);
  IF v_grant_guc IS NOT NULL AND v_grant_guc <> v_act.agent_grant_id::TEXT THEN
    RAISE EXCEPTION 'mismatched app.current_agent_grant_id GUC'
      USING ERRCODE = '42501';
  END IF;

  -- Live re-evaluation of AgentGrant & org policy bounds at approval time.
  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;
  SELECT * INTO v_grant
    FROM public.agent_grants
   WHERE id = v_act.agent_grant_id
     AND user_id = p_user_id
   FOR SHARE;

  IF NOT FOUND THEN
    v_cancel_reason := 'grant_not_found';
  ELSIF v_grant.revoked_at IS NOT NULL THEN
    v_cancel_reason := 'grant_revoked';
  ELSIF v_grant.expires_at <= now() THEN
    v_cancel_reason := 'grant_expired';
  ELSIF v_grant.last_used_at + make_interval(secs => v_policy.grant_idle_ttl_seconds) <= now() THEN
    v_cancel_reason := 'grant_idle_expired';
  ELSIF NOT (v_act.required_scope = ANY(v_grant.scopes)) THEN
    v_cancel_reason := 'grant_scope_revoked';
  ELSIF NOT (v_act.required_scope = ANY(v_policy.max_scopes)) THEN
    v_cancel_reason := 'org_policy_scope_disallowed';
  END IF;

  IF v_cancel_reason IS NOT NULL THEN
    UPDATE public.agent_pending_actions
       SET status = 'cancelled',
           error_detail = v_cancel_reason
     WHERE id = v_act.id AND user_id = p_user_id;

    INSERT INTO public.agent_audit_log (
      user_id, agent_grant_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, confirmation_id, metadata, client_ip
    )
    VALUES (
      p_user_id, v_act.agent_grant_id, v_act.client_id, 'http',
      'action.approve.' || v_act.tool_name, 'agent_pending_action',
      ARRAY[v_act.id::TEXT], 'denied', v_act.id,
      jsonb_build_object('reason', v_cancel_reason), p_ip
    );

    PERFORM public.app_notify(
      'agent_pending',
      jsonb_build_object('event', 'cancelled', 'user_id', p_user_id, 'action_id', v_act.id::TEXT, 'reason', v_cancel_reason)::text
    );

    RETURN jsonb_build_object(
      'status', 'cancelled',
      'actionId', v_act.id::TEXT,
      'actionStatus', 'cancelled',
      'reason', v_cancel_reason,
      'errorDetail', v_cancel_reason,
      'decidedAt', to_char(v_act.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    );
  END IF;

  SELECT id INTO v_primary_mb
    FROM public.mailboxes
   WHERE user_id = p_user_id AND is_primary = TRUE
   LIMIT 1;

  v_payload := v_act.payload;

  -- Execute domain mutation inside an implicit savepoint so any BZxxx or
  -- domain rejection transitions the row cleanly to 'failed' with error_detail
  -- instead of leaving 'executing' or rolling back to 'pending'.
  BEGIN
    IF v_act.tool_name = 'mail_send' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;
      IF NOT public.rls_caller_is_privileged() AND NOT public.rls_mailbox_in_scope(v_mb_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
      END IF;

      SELECT * INTO v_mb_row FROM public.mailboxes WHERE id = v_mb_id AND enabled = TRUE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox unavailable' USING ERRCODE = 'BZ002';
      END IF;
      v_is_owner := (v_mb_row.user_id IS NOT DISTINCT FROM p_user_id);
      IF NOT v_is_owner AND NOT v_grant.allow_delegated_mailboxes THEN
        RAISE EXCEPTION 'delegated mailboxes disabled on grant'
          USING ERRCODE = 'BZ330', HINT = '{"type":"delegated_mailboxes_disabled"}';
      END IF;

      DECLARE
        v_draft_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'draftId', '')), '')::BIGINT;
        v_expected_snap TEXT := NULLIF(btrim(COALESCE(v_payload->>'draftSnapshotSha256', '')), '');
        v_draft_msg public.messages%ROWTYPE;
        v_live_snap JSONB;
        v_from_addr TEXT;
        v_to JSONB;
        v_cc JSONB;
        v_bcc JSONB;
        v_subject TEXT;
        v_body_text TEXT;
        v_in_reply_to TEXT;
        v_references TEXT;
        v_raw_ref TEXT;
        v_msg_id_hdr TEXT;
        v_size_bytes BIGINT;
        v_has_att BOOLEAN := FALSE;
        v_src_id BIGINT := NULL;
        v_src_rec TIMESTAMPTZ := NULL;
        v_sent_id BIGINT;
        v_draft_tag_id BIGINT;
        v_cur_state BIGINT;
      BEGIN
        IF v_draft_id IS NOT NULL THEN
          PERFORM 1 FROM public.mailboxes WHERE id = v_mb_id FOR UPDATE;
          SELECT * INTO v_draft_msg
            FROM public.messages
           WHERE id = v_draft_id
             AND mailbox_id = v_mb_id
             AND NOT is_deleted
           FOR UPDATE;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'draft no longer exists'
              USING ERRCODE = 'BZ332', HINT = '{"type":"draft_not_found"}';
          END IF;
          IF NOT v_draft_msg.is_draft THEN
            RAISE EXCEPTION 'target message is no longer a draft'
              USING ERRCODE = 'BZ331', HINT = '{"type":"not_a_draft"}';
          END IF;
          IF EXISTS (
            SELECT 1
              FROM public.message_tags mt
              JOIN public.tags t ON t.id = mt.tag_id
             WHERE mt.message_id = v_draft_msg.id
               AND mt.received_at = v_draft_msg.received_at
               AND t.mailbox_id = v_mb_id
               AND ((t.exclusive_group = 'location' AND t.name = 'Spam')
                    OR t.exclusive_group = 'quarantine'
                    OR t.name = 'Quarantined')
          ) THEN
            RAISE EXCEPTION 'draft is in Spam or Quarantined'
              USING ERRCODE = 'BZ330', HINT = '{"type":"spam_or_quarantined_excluded"}';
          END IF;

          -- Reuse the staging digest under the draft lock. An unavailable
          -- snapshot must fail closed just like an altered one. Compare the
          -- staged wire headers too. Before V322 the digest omitted them, so
          -- clearing a reply could otherwise match an ordinary draft digest.
          v_live_snap := public.agent_pending_action_draft_snapshot(p_user_id, v_mb_id, v_draft_id);
          IF v_expected_snap IS NULL OR
             v_payload->>'inReplyTo' IS DISTINCT FROM v_draft_msg.in_reply_to OR
             v_payload->>'references' IS DISTINCT FROM v_draft_msg.references_hdr OR
             v_live_snap->>'draftSnapshotSha256' IS DISTINCT FROM v_expected_snap THEN
            RAISE EXCEPTION 'draft_modified_after_staging'
              USING ERRCODE = 'BZ331', HINT = '{"type":"draft_modified_after_staging"}';
          END IF;

          v_raw_ref := v_draft_msg.raw_ref;
          v_msg_id_hdr := v_draft_msg.message_id;
          v_from_addr := v_draft_msg.from_addr;
          v_to := v_draft_msg.to_addrs;
          v_cc := v_draft_msg.cc_addrs;
          v_bcc := v_draft_msg.bcc_addrs;
          v_subject := v_draft_msg.subject;
          v_in_reply_to := v_draft_msg.in_reply_to;
          v_references := v_draft_msg.references_hdr;
          v_body_text := COALESCE(v_draft_msg.body_text, '');
          v_size_bytes := v_draft_msg.size_bytes;
          v_has_att := (v_draft_msg.has_attachments OR jsonb_array_length(v_live_snap->'attachments') > 0);
          v_src_id := v_draft_msg.id;
          v_src_rec := v_draft_msg.received_at;
        ELSE
          v_from_addr := COALESCE(NULLIF(btrim(COALESCE(v_payload->>'fromAddr', '')), ''), v_mb_row.email);
          v_to := COALESCE(v_payload->'to', '[]'::jsonb);
          v_cc := COALESCE(v_payload->'cc', '[]'::jsonb);
          v_bcc := COALESCE(v_payload->'bcc', '[]'::jsonb);
          v_subject := COALESCE(v_payload->>'subject', '');
          v_body_text := COALESCE(v_payload->>'bodyText', '');
          v_in_reply_to := NULLIF(btrim(COALESCE(v_payload->>'inReplyTo', '')), '');
          v_references := NULLIF(btrim(COALESCE(v_payload->>'references', '')), '');
          v_msg_id_hdr := '<' || gen_random_uuid()::text || '@agent.setjoin.local>';
          v_raw_ref := 'Message-ID: ' || v_msg_id_hdr || E'\r\n'
            || 'From: ' || public.email_header_value(v_from_addr) || E'\r\n'
            || 'To: ' || public.email_header_value(COALESCE((
                 SELECT string_agg(
                   COALESCE(NULLIF(r->>'name', ''), r->>'email') || ' <' || (r->>'email') || '>', ', '
                 ) FROM jsonb_array_elements(v_to) AS r
               ), '')) || E'\r\n'
            || 'Subject: ' || public.email_header_value(v_subject) || E'\r\n'
            || 'Date: ' || to_char(now() AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n'
            || 'Content-Type: text/plain; charset=utf-8' || E'\r\n\r\n' || v_body_text;
          v_size_bytes := octet_length(v_raw_ref);
        END IF;

        v_sent_id := public.send(
          p_user_id, v_mb_id, v_raw_ref, v_msg_id_hdr, v_from_addr,
          v_to, v_cc, v_bcc, v_subject,
          v_in_reply_to, v_references, v_body_text, NULL,
          v_size_bytes, v_has_att,
          NULL, FALSE, FALSE,
          v_src_id, v_src_rec
        );

        IF v_sent_id IS NULL THEN
          v_final_status := 'awaiting_org_approval';
          v_result_summary := jsonb_build_object(
            'heldForApproval', TRUE,
            'mailboxId', v_mb_id
          );
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_draft_id,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_send_held',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
        ELSE
          IF v_draft_id IS NOT NULL THEN
            IF v_has_att THEN
              INSERT INTO public.message_attachments
                (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
              SELECT v_sent_id, ms.received_at, ma.blob_sha256, ma.content_type, ma.filename,
                     ma.content_id, ma.disposition, ma.size_bytes
                FROM public.message_attachments ma, public.messages ms
               WHERE ma.message_id = v_draft_id AND ma.received_at = v_src_rec
                 AND ms.id = v_sent_id;
            END IF;
            SELECT mt.tag_id INTO v_draft_tag_id
              FROM public.message_tags mt
              JOIN public.tags t ON t.id = mt.tag_id
             WHERE mt.message_id = v_draft_id AND mt.received_at = v_src_rec
               AND t.mailbox_id = v_mb_id AND mt.is_primary = TRUE
             LIMIT 1;
            SELECT jmap_email_state INTO v_cur_state FROM public.mailboxes WHERE id = v_mb_id;
            PERFORM public.delete_draft_message(v_draft_id, v_src_rec, v_mb_id, FALSE);
            IF v_cur_state IS NOT NULL THEN
              PERFORM public.append_email_change(
                v_mb_id, v_cur_state, v_draft_id, 'destroyed',
                COALESCE(v_draft_tag_id, v_draft_msg.folder_id), v_draft_msg.imap_uid
              );
            END IF;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_sent_id,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_send',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'sentMessageId', v_sent_id::TEXT,
            'mailboxId', v_mb_id
          );
        END IF;
      END;

    ELSIF v_act.tool_name = 'mail_trash' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;
      IF NOT public.rls_caller_is_privileged() AND NOT public.rls_mailbox_in_scope(v_mb_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
      END IF;

      SELECT * INTO v_mb_row FROM public.mailboxes WHERE id = v_mb_id AND enabled = TRUE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox unavailable' USING ERRCODE = 'BZ002';
      END IF;
      v_is_owner := (v_mb_row.user_id IS NOT DISTINCT FROM p_user_id);
      IF NOT v_is_owner AND NOT v_grant.allow_delegated_mailboxes THEN
        RAISE EXCEPTION 'delegated mailboxes disabled on grant'
          USING ERRCODE = 'BZ330', HINT = '{"type":"delegated_mailboxes_disabled"}';
      END IF;
      IF NOT v_is_owner AND NOT EXISTS (
        SELECT 1 FROM public.mailbox_delegates
         WHERE mailbox_id = v_mb_id AND user_id = p_user_id AND permission = 'full_access'
      ) THEN
        RAISE EXCEPTION 'full_access required to trash delegated mail' USING ERRCODE = 'BZ002';
      END IF;

      DECLARE
        v_msg_ids BIGINT[];
        v_found_count INT;
        v_destroy_res JSONB;
        v_tid BIGINT;
      BEGIN
        SELECT COALESCE(array_agg(DISTINCT el::BIGINT ORDER BY el::BIGINT), '{}'::BIGINT[])
          INTO v_msg_ids
          FROM jsonb_array_elements_text(COALESCE(v_payload->'messageIds', '[]'::jsonb)) AS el
         WHERE el ~ '^[1-9][0-9]{0,18}$';

        IF cardinality(v_msg_ids) < 1 OR cardinality(v_msg_ids) > 25 THEN
          RAISE EXCEPTION 'messageIds must contain 1..25 valid IDs' USING ERRCODE = 'BZ331';
        END IF;

        IF EXISTS (
          SELECT 1
            FROM public.messages m
            JOIN public.message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at
            JOIN public.tags t ON t.id = mt.tag_id
           WHERE m.mailbox_id = v_mb_id
             AND m.id = ANY(v_msg_ids)
             AND ((t.exclusive_group = 'location' AND t.name = 'Spam')
                  OR t.exclusive_group = 'quarantine'
                  OR t.name = 'Quarantined')
        ) THEN
          RAISE EXCEPTION 'Spam or Quarantined messages excluded'
            USING ERRCODE = 'BZ330', HINT = '{"type":"spam_or_quarantined_excluded"}';
        END IF;

        SELECT count(*)::int INTO v_found_count
          FROM public.messages
         WHERE mailbox_id = v_mb_id AND id = ANY(v_msg_ids) AND NOT is_deleted;
        IF v_found_count <> cardinality(v_msg_ids) THEN
          RAISE EXCEPTION 'one or more messages not found' USING ERRCODE = 'BZ332';
        END IF;

        v_destroy_res := public.jmap_email_set_destroy(v_mb_id, v_msg_ids);
        IF jsonb_array_length(COALESCE(v_destroy_res->'destroyed', '[]'::jsonb)) = 0 THEN
          RAISE EXCEPTION 'failed to trash messages' USING ERRCODE = 'BZ331';
        END IF;

        FOREACH v_tid IN ARRAY v_msg_ids LOOP
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_tid,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_trash',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
        END LOOP;

        v_final_status := 'executed';
        v_result_summary := jsonb_build_object(
          'mailboxId', v_mb_id,
          'trashedIds', v_destroy_res->'destroyed',
          'state', COALESCE(v_destroy_res->>'newState', '')
        );
      END;

    ELSIF v_act.tool_name = 'calendar_propose_mutate' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;

      DECLARE
        v_cal_action TEXT := lower(btrim(COALESCE(v_payload->>'action', '')));
        v_cal_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'calendarId', '')), '')::BIGINT;
        v_ev_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'eventId', '')), '')::BIGINT;
        v_delegated_from TEXT := NULLIF(btrim(COALESCE(v_payload->>'delegatedFrom', '')), '');
        v_cal_mb_id BIGINT := v_mb_id;
        v_cal_audit_mb_id BIGINT := v_mb_id;
        v_cal_owner_uid BIGINT;
        v_org_email TEXT := COALESCE(v_delegated_from, v_user_email);
        v_org_name TEXT := COALESCE(v_user_name, '');
        v_clean JSONB;
        v_res JSONB;
        v_created_id BIGINT;
        v_ev_row RECORD;
        v_att JSONB;
        v_has_non_org_att BOOLEAN := FALSE;
        v_invite_row JSONB;
      BEGIN
        IF v_cal_action NOT IN ('create', 'update', 'delete', 'cancel') THEN
          RAISE EXCEPTION 'invalid calendar action' USING ERRCODE = 'BZ331';
        END IF;

        IF v_cal_id IS NOT NULL THEN
          SELECT c.mailbox_id, m.user_id INTO v_cal_mb_id, v_cal_owner_uid
            FROM public.calendars c
            JOIN public.mailboxes m ON m.id = c.mailbox_id
           WHERE c.id = v_cal_id;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'calendar not found' USING ERRCODE = 'BZ332';
          END IF;
        END IF;

        IF v_ev_id IS NOT NULL THEN
          SELECT ce.*, c.mailbox_id AS cal_mailbox_id, m.user_id AS cal_owner_uid
            INTO v_ev_row
            FROM public.calendar_events ce
            JOIN public.calendars c ON c.id = ce.calendar_id
            JOIN public.mailboxes m ON m.id = c.mailbox_id
           WHERE ce.id = v_ev_id
           FOR UPDATE OF ce;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'calendar event not found' USING ERRCODE = 'BZ332';
          END IF;
          v_cal_id := v_ev_row.calendar_id;
          v_cal_mb_id := v_ev_row.cal_mailbox_id;
          v_cal_owner_uid := v_ev_row.cal_owner_uid;
        END IF;

        v_cal_audit_mb_id := CASE
          WHEN public.rls_caller_is_privileged() OR public.rls_mailbox_in_scope(v_cal_mb_id)
            THEN v_cal_mb_id
          ELSE v_mb_id
        END;

        -- Verify authorization on v_cal_mb_id / v_cal_id:
        -- either owner, delegated mailbox (with allow_delegated_mailboxes + permission),
        -- or shared calendar ACL ('write'/'admin').
        IF v_cal_mb_id <> v_primary_mb OR v_delegated_from IS NOT NULL THEN
          IF NOT v_grant.allow_delegated_mailboxes AND v_cal_id IS NULL THEN
            RAISE EXCEPTION 'delegated mailboxes disabled on grant' USING ERRCODE = 'BZ330';
          END IF;
          IF v_cal_owner_uid IS DISTINCT FROM p_user_id THEN
            IF NOT (
              (v_grant.allow_delegated_mailboxes AND EXISTS (
                SELECT 1 FROM public.mailbox_delegates
                 WHERE mailbox_id = v_cal_mb_id
                   AND user_id = p_user_id
                   AND permission IN ('full_access', 'manage_calendar', 'send_as')
              ))
              OR (v_cal_id IS NOT NULL AND (
                public.rls_calendar_acl_for_current_user(v_cal_id, ARRAY['write', 'admin'])
                OR (v_cal_owner_uid IS NOT NULL AND public.calendar_effective_acl(p_user_id, v_cal_owner_uid) IN ('write', 'admin'))
              ))
            ) THEN
              RAISE EXCEPTION 'calendar write permission denied' USING ERRCODE = 'BZ330';
            END IF;
          END IF;
        END IF;

        IF v_cal_action = 'create' THEN
          IF v_cal_id IS NULL THEN
            SELECT id INTO v_cal_id
              FROM public.calendars
             WHERE mailbox_id = v_cal_mb_id AND is_default = TRUE
             LIMIT 1;
            IF v_cal_id IS NULL THEN
              RAISE EXCEPTION 'no default calendar' USING ERRCODE = 'BZ332';
            END IF;
          END IF;

          v_clean := (v_payload - 'action' - 'mailboxId' - 'eventId')
                     || jsonb_build_object('calendarId', v_cal_id::text);
          v_res := public.jmap_calendar_event_set_create(
            v_cal_mb_id,
            p_user_id,
            v_org_email,
            jsonb_build_object('ev', v_clean)
          );
          v_created_id := NULLIF(v_res->'created'->>'ev', '')::BIGINT;
          IF v_created_id IS NULL THEN
            RAISE EXCEPTION 'calendar event creation failed: %', COALESCE((v_res->'notCreated'->'ev')::text, '{}')
              USING ERRCODE = 'BZ331';
          END IF;

          IF EXISTS (
            SELECT 1 FROM public.event_attendees ea
             WHERE ea.event_id = v_created_id
               AND lower(btrim(ea.email)) <> lower(btrim(v_org_email))
          ) THEN
            UPDATE public.calendar_events
               SET is_meeting = TRUE,
                   organizer_email = COALESCE(NULLIF(organizer_email, ''), v_org_email),
                   organizer_name = COALESCE(NULLIF(organizer_name, ''), v_org_name)
             WHERE id = v_created_id AND calendar_id = v_cal_id;

            SELECT p INTO v_imip_payload
              FROM public.calendar_finalize_create_invites(
                v_cal_mb_id, ARRAY[v_created_id], v_org_email, v_org_name
              ) AS p
             LIMIT 1;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_create',
              'event_id', v_created_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'create',
            'eventId', v_created_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'update' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          v_clean := (v_payload - 'action' - 'mailboxId' - 'eventId' - 'calendarId' - 'attendees' - 'delegatedFrom');
          v_res := public.jmap_calendar_event_set_update(
            v_cal_mb_id,
            jsonb_build_object(v_ev_id::text, v_clean)
          );
          IF (v_res->'notUpdated'->(v_ev_id::text)) IS NOT NULL THEN
            RAISE EXCEPTION 'calendar event update failed' USING ERRCODE = 'BZ331';
          END IF;

          IF v_payload ? 'attendees' AND jsonb_typeof(v_payload->'attendees') = 'array' THEN
            DELETE FROM public.event_attendees WHERE event_id = v_ev_id;
            FOR v_att IN SELECT * FROM jsonb_array_elements(v_payload->'attendees') LOOP
              INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
              VALUES (
                v_ev_id,
                v_att->>'email',
                v_att->>'name',
                COALESCE(v_att->>'role', 'required'),
                'needs-action',
                TRUE
              );
            END LOOP;
          END IF;

          SELECT EXISTS (
            SELECT 1 FROM public.event_attendees ea
             WHERE ea.event_id = v_ev_id
               AND lower(btrim(ea.email)) <> lower(btrim(COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email)))
          ) INTO v_has_non_org_att;

          IF v_has_non_org_att THEN
            UPDATE public.calendar_events
               SET is_meeting = TRUE,
                   organizer_email = COALESCE(NULLIF(organizer_email, ''), v_org_email),
                   organizer_name = COALESCE(NULLIF(organizer_name, ''), v_org_name)
             WHERE id = v_ev_id AND calendar_id = v_cal_id;

            v_invite_row := public.jmap_calendar_event_send_update(v_cal_mb_id, v_ev_id);
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'REQUEST');
            END IF;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_update',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'update',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'cancel' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          IF v_ev_row.is_meeting THEN
            v_invite_row := public.calendar_send_invite(
              v_ev_id,
              COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
              v_cal_mb_id
            );
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'CANCEL', 'status', 'cancelled');
            END IF;
          END IF;
          v_res := public.calendar_process_itip_cancel(
            v_ev_row.uid,
            v_cal_mb_id,
            COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
            NULL
          );
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_cancel',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'cancel',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'cancelled', TRUE,
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'delete' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          IF v_ev_row.is_meeting THEN
            v_invite_row := public.calendar_send_invite(
              v_ev_id,
              COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
              v_cal_mb_id
            );
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'CANCEL', 'status', 'cancelled');
            END IF;
          END IF;
          v_res := public.jmap_calendar_event_set_destroy(v_cal_mb_id, ARRAY[v_ev_id]);
          IF jsonb_array_length(COALESCE(v_res->'destroyed', '[]'::jsonb)) = 0 THEN
            RAISE EXCEPTION 'calendar event delete failed' USING ERRCODE = 'BZ332';
          END IF;
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_delete',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'delete',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));
        END IF;
      END;

    ELSIF v_act.tool_name = 'drive_share' THEN
      DECLARE
        v_space_id       BIGINT := NULLIF(btrim(COALESCE(v_payload->>'spaceId', '')), '')::BIGINT;
        v_folder_node_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'folderNodeId', '')), '')::BIGINT;
        v_grantee_id     BIGINT := NULLIF(btrim(COALESCE(v_payload->>'granteeUserId', '')), '')::BIGINT;
        v_role           TEXT := lower(btrim(COALESCE(v_payload->>'role', '')));
        v_space          public.drive_spaces%ROWTYPE;
        v_folder_space   BIGINT;
        v_folder_kind    TEXT;
        v_precheck       JSONB;
        v_res            JSONB;
      BEGIN
        IF v_space_id IS NULL OR v_grantee_id IS NULL OR v_role = '' THEN
          RAISE EXCEPTION 'invalid drive_share payload' USING ERRCODE = 'BZ331';
        END IF;

        SELECT * INTO v_space FROM public.drive_spaces WHERE id = v_space_id FOR SHARE;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive space not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_space.classification <> 'regular'
           OR v_space.chat_channel_id IS NOT NULL
           OR v_space.meeting_id IS NOT NULL THEN
          RAISE EXCEPTION 'drive space is excluded from agent access'
            USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
        END IF;

        v_precheck := public.agent_drive_share_precheck(
          p_user_id, v_space_id, v_folder_node_id, NULL, v_grantee_id, v_role
        );
        IF COALESCE(v_precheck->>'status', '') <> 'ok' THEN
          IF v_precheck->>'status' = 'not_found' THEN
            RAISE EXCEPTION 'drive share target not found'
              USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
          ELSIF v_precheck->>'status' = 'excluded' THEN
            RAISE EXCEPTION 'drive space is excluded from agent access'
              USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
          ELSIF v_precheck->>'status' = 'forbidden' THEN
            RAISE EXCEPTION 'drive share forbidden: %', COALESCE(v_precheck->>'reason', 'forbidden')
              USING ERRCODE = 'BZ215', HINT = '{"type":"forbidden"}';
          ELSE
            RAISE EXCEPTION 'invalid drive_share arguments: %', COALESCE(v_precheck->>'detail', 'invalid')
              USING ERRCODE = 'BZ331', HINT = '{"type":"invalid"}';
          END IF;
        END IF;

        IF v_folder_node_id IS NOT NULL THEN
          SELECT space_id, kind INTO v_folder_space, v_folder_kind
            FROM public.drive_nodes
           WHERE id = v_folder_node_id AND deleted_at IS NULL AND purged_at IS NULL
           FOR SHARE;
          IF NOT FOUND OR v_folder_space <> v_space_id OR v_folder_kind <> 'folder' THEN
            RAISE EXCEPTION 'target folder not found' USING ERRCODE = 'BZ332';
          END IF;
          IF NOT public.drive_subtree_admin(p_user_id, v_folder_node_id) THEN
            RAISE EXCEPTION 'folder-admin rights required' USING ERRCODE = 'BZ140';
          END IF;
          v_res := public.drive_folder_member_grant(
            p_user_id, v_space_id, v_folder_node_id, v_grantee_id, v_role
          );
        ELSE
          IF NOT public.drive_runtime_has_space_root_capability(p_user_id, v_space_id, 'manage_acl') THEN
            RAISE EXCEPTION 'manager role required' USING ERRCODE = 'BZ140';
          END IF;
          v_res := public.drive_member_grant(
            p_user_id, v_space_id, v_grantee_id, v_role
          );
        END IF;

        IF v_res->>'status' = 'pending' THEN
          v_final_status := 'awaiting_org_approval';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'heldForApproval', TRUE,
            'approvalRequestId', v_res->'requestId',
            'spaceId', v_space_id,
            'folderNodeId', CASE WHEN v_folder_node_id IS NULL THEN NULL ELSE v_folder_node_id::TEXT END,
            'granteeUserId', v_grantee_id,
            'role', v_role
          ));
        ELSE
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'status', COALESCE(v_res->>'status', 'granted'),
            'spaceId', v_space_id,
            'folderNodeId', CASE WHEN v_folder_node_id IS NULL THEN NULL ELSE v_folder_node_id::TEXT END,
            'granteeUserId', v_grantee_id,
            'role', v_role
          ));
        END IF;
      END;

    ELSIF v_act.tool_name = 'drive_delete' THEN
      DECLARE
        v_node_id           BIGINT := NULLIF(btrim(COALESCE(v_payload->>'nodeId', '')), '')::BIGINT;
        v_expected_space_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'spaceId', '')), '')::BIGINT;
        v_permanent         BOOLEAN := COALESCE((v_payload->>'permanent')::BOOLEAN, FALSE);
        v_node              public.drive_nodes%ROWTYPE;
        v_space             public.drive_spaces%ROWTYPE;
      BEGIN
        IF v_node_id IS NULL THEN
          RAISE EXCEPTION 'nodeId is required' USING ERRCODE = 'BZ331';
        END IF;

        SELECT * INTO v_node
          FROM public.drive_nodes
         WHERE id = v_node_id
         FOR UPDATE;
        IF NOT FOUND OR v_node.purged_at IS NOT NULL THEN
          RAISE EXCEPTION 'drive node not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_expected_space_id IS NOT NULL AND v_node.space_id <> v_expected_space_id THEN
          RAISE EXCEPTION 'drive node moved after staging'
            USING ERRCODE = 'BZ331', HINT = '{"type":"node_moved_after_staging"}';
        END IF;

        SELECT * INTO v_space FROM public.drive_spaces WHERE id = v_node.space_id FOR SHARE;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive space not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_space.classification <> 'regular'
           OR v_space.chat_channel_id IS NOT NULL
           OR v_space.meeting_id IS NOT NULL THEN
          RAISE EXCEPTION 'drive space is excluded from agent access'
            USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
        END IF;

        IF NOT public.drive_runtime_has_node_capability(p_user_id, v_node_id, 'delete') THEN
          RAISE EXCEPTION 'delete capability required' USING ERRCODE = 'BZ140';
        END IF;

        IF v_permanent THEN
          IF v_node.deleted_at IS NULL THEN
            RAISE EXCEPTION 'node must be trashed first' USING ERRCODE = 'BZ141';
          END IF;
          IF NOT public.drive_runtime_has_node_capability(p_user_id, v_node_id, 'manage_acl') THEN
            RAISE EXCEPTION 'manage_acl capability required' USING ERRCODE = 'BZ140';
          END IF;
          PERFORM public.drive_node_destroy(p_user_id, v_node_id);
        ELSE
          IF v_node.deleted_at IS NOT NULL THEN
            RAISE EXCEPTION 'node already deleted' USING ERRCODE = 'BZ332';
          END IF;
          PERFORM public.drive_node_trash(p_user_id, v_node_id);
        END IF;

        v_final_status := 'executed';
        v_result_summary := jsonb_build_object(
          'nodeId', v_node_id::TEXT,
          'spaceId', v_node.space_id,
          'permanent', v_permanent,
          'action', CASE WHEN v_permanent THEN 'destroyed' ELSE 'trashed' END
        );
      END;

    ELSIF v_act.tool_name = 'chat_post_message' THEN
      DECLARE
        v_chat_action   TEXT := lower(btrim(COALESCE(v_payload->>'action', 'post')));
        v_channel_id    BIGINT := NULLIF(btrim(COALESCE(v_payload->>'channelId', '')), '')::BIGINT;
        v_message_id    BIGINT := NULLIF(btrim(COALESCE(v_payload->>'messageId', '')), '')::BIGINT;
        v_parent_id     BIGINT := NULLIF(btrim(COALESCE(v_payload->>'parentMessageId', '')), '')::BIGINT;
        v_body          TEXT := v_payload->>'body';
        v_compliance_on BOOLEAN := COALESCE(
          (SELECT enabled FROM public.feature_toggles WHERE key = 'feature.chat_compliance'),
          FALSE
        );
        v_send_res      JSONB;
        v_new_msg_id    BIGINT;
        v_new_seq       BIGINT;
        v_msg_channel   BIGINT;
      BEGIN
        IF v_chat_action = 'post' THEN
          IF v_channel_id IS NULL THEN
            RAISE EXCEPTION 'channelId is required' USING ERRCODE = 'BZ331';
          END IF;
          v_send_res := public.chat_message_send(
            p_user_id, v_channel_id, v_body, v_parent_id
          );
          v_new_msg_id := (v_send_res->>'messageId')::BIGINT;
          v_new_seq := (v_send_res->>'seq')::BIGINT;
          PERFORM public.chat_access_audit(
            p_user_id, v_channel_id, 'message.send', 'message', v_new_msg_id,
            NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
            p_ip, NULL
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'post',
            'channelId', v_channel_id::TEXT,
            'messageId', v_new_msg_id::TEXT,
            'seq', v_new_seq
          );
        ELSIF v_chat_action = 'edit' THEN
          IF v_message_id IS NULL THEN
            RAISE EXCEPTION 'messageId is required' USING ERRCODE = 'BZ331';
          END IF;
          SELECT channel_id INTO v_msg_channel
            FROM public.chat_messages
           WHERE id = v_message_id;
          IF v_msg_channel IS NULL OR (v_channel_id IS NOT NULL AND v_msg_channel <> v_channel_id) THEN
            RAISE EXCEPTION 'chat message not found or channel mismatch' USING ERRCODE = 'BZ167';
          END IF;
          v_new_seq := public.chat_message_edit(p_user_id, v_message_id, v_body);
          IF NOT v_compliance_on THEN
            PERFORM public.chat_access_audit(
              p_user_id, v_msg_channel, 'message.edit', 'message', v_message_id,
              NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
              p_ip, NULL
            );
          END IF;
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'edit',
            'channelId', v_msg_channel::TEXT,
            'messageId', v_message_id::TEXT,
            'seq', v_new_seq
          );
        ELSIF v_chat_action = 'delete' THEN
          IF v_message_id IS NULL THEN
            RAISE EXCEPTION 'messageId is required' USING ERRCODE = 'BZ331';
          END IF;
          SELECT channel_id INTO v_msg_channel
            FROM public.chat_messages
           WHERE id = v_message_id;
          IF v_msg_channel IS NULL OR (v_channel_id IS NOT NULL AND v_msg_channel <> v_channel_id) THEN
            RAISE EXCEPTION 'chat message not found or channel mismatch' USING ERRCODE = 'BZ167';
          END IF;
          v_new_seq := public.chat_message_delete(p_user_id, v_message_id);
          IF NOT v_compliance_on THEN
            PERFORM public.chat_access_audit(
              p_user_id, v_msg_channel, 'message.delete', 'message', v_message_id,
              NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
              p_ip, NULL
            );
          END IF;
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'delete',
            'channelId', v_msg_channel::TEXT,
            'messageId', v_message_id::TEXT,
            'seq', v_new_seq
          );
        ELSE
          RAISE EXCEPTION 'invalid chat_post_message action: %', v_chat_action
            USING ERRCODE = 'BZ331';
        END IF;
      END;

    ELSE
      RAISE EXCEPTION 'unsupported pending action tool: %', v_act.tool_name
        USING ERRCODE = 'BZ331';
    END IF;

  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS
      v_err_state = RETURNED_SQLSTATE,
      v_err_msg = MESSAGE_TEXT,
      v_err_hint = PG_EXCEPTION_HINT;
    v_final_status := 'failed';
    v_error_detail := left(
      COALESCE(NULLIF(v_err_state, ''), 'ERR') || ': ' || COALESCE(NULLIF(v_err_msg, ''), 'execution failed'),
      1024
    );
    v_result_summary := jsonb_strip_nulls(jsonb_build_object(
      'sqlstate', NULLIF(v_err_state, ''),
      'hint', NULLIF(v_err_hint, '')
    ));
  END;

  UPDATE public.agent_pending_actions
     SET status = v_final_status,
         result_summary = v_result_summary,
         error_detail = v_error_detail
   WHERE id = v_act.id
     AND user_id = p_user_id
     AND status = 'executing'
   RETURNING * INTO STRICT v_act;

  -- The winning claim holds the action lock through COMMIT. Keep this
  -- outside the domain savepoint so a missing receipt aborts the effect.
  -- Match the Rust confirm-approve envelope using PostgreSQL's canonical UUID.
  IF v_final_status IN ('executed', 'awaiting_org_approval') THEN
    INSERT INTO public.rust_operation_receipts (operation_id, family, command)
    VALUES (
      left(encode(sha256(convert_to('agent-op:confirm-approve:' || v_act.id::text, 'UTF8')), 'hex'), 32)::uuid,
      'agent', 'pending_action.execute'
    )
    RETURNING operation_id INTO STRICT v_operation_id;
  END IF;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, confirmation_id, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_act.agent_grant_id,
    v_act.client_id,
    'http',
    'action.approve.' || v_act.tool_name,
    'agent_pending_action',
    ARRAY[v_act.id::TEXT],
    CASE
      WHEN v_final_status = 'executed' THEN 'ok'
      WHEN v_final_status = 'awaiting_org_approval' THEN 'confirmation_required'
      ELSE 'error'
    END,
    v_act.id,
    jsonb_strip_nulls(jsonb_build_object(
      'final_status', v_final_status,
      'mailbox_id', v_act.target_mailbox_id,
      'error_detail', v_error_detail
    )),
    p_ip
  );

  PERFORM public.app_notify(
    'agent_pending',
    jsonb_build_object(
      'event', v_final_status,
      'user_id', p_user_id,
      'action_id', v_act.id::TEXT
    )::text
  );
  IF v_primary_mb IS NOT NULL THEN
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_primary_mb || ':0:AgentPending');
  END IF;

  RETURN jsonb_strip_nulls(jsonb_build_object(
    'status', v_final_status,
    'actionId', v_act.id::TEXT,
    'actionStatus', v_final_status,
    'decidedAt', to_char(v_act.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'resultSummary', v_result_summary,
    'errorDetail', v_error_detail
  ));
END;
$$;

-- Source: sql/reducers/agent_pending_action_get.sql
-- ── 2. Read a PendingAgentAction preview / status ────────────────────────────
CREATE OR REPLACE FUNCTION agent_pending_action_get(
  p_user_id BIGINT,
  p_action_id UUID
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_agent_grant_id UUID := NULLIF(current_setting('app.current_agent_grant_id', true), '')::uuid;
  v_row RECORD;
  v_eff_status TEXT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Wait for the winning UPDATE to finish before taking a fresh snapshot
  -- of the authorized action, its live grant and the optional marker.
  PERFORM 1
    FROM public.agent_pending_actions a
   WHERE a.id = p_action_id
     AND a.user_id = p_user_id
     AND (v_agent_grant_id IS NULL OR a.agent_grant_id = v_agent_grant_id)
     FOR SHARE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;

  SELECT a.*,
         replace(r.operation_id::text, '-', '') AS operation_id,
         ag.name AS grant_name,
         (ag.revoked_at IS NULL AND ag.expires_at > now()
          AND ag.last_used_at + make_interval(secs => policy.grant_idle_ttl_seconds) > now()
          AND a.required_scope = ANY(ag.scopes)
          AND a.required_scope = ANY(policy.max_scopes)) IS TRUE AS grant_active
    INTO v_row
    FROM public.agent_pending_actions a
    JOIN public.users u ON u.id = a.user_id AND u.enabled
    JOIN public.agent_org_policies policy ON policy.id = 1
    LEFT JOIN public.agent_grants ag
      ON ag.id = a.agent_grant_id AND ag.user_id = a.user_id
    LEFT JOIN public.rust_operation_receipts r
      ON a.status IN ('executed', 'awaiting_org_approval')
     AND r.family = 'agent' AND r.command = 'pending_action.execute'
     AND r.operation_id = left(encode(sha256(convert_to('agent-op:confirm-approve:' || a.id::text, 'UTF8')), 'hex'), 32)::uuid
   WHERE a.id = p_action_id
     AND a.user_id = p_user_id
     AND (v_agent_grant_id IS NULL OR a.agent_grant_id = v_agent_grant_id);

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  v_eff_status := CASE
    WHEN v_row.status = 'pending' AND v_row.expires_at <= now() THEN 'expired'
    ELSE v_row.status
  END;
  IF v_agent_grant_id IS NOT NULL AND (
    NOT v_enabled OR NOT v_row.grant_active
    OR public.check_user_app_entitlement(p_user_id, split_part(v_row.required_scope, ':', 1)) IS NOT TRUE
  ) THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'actionId', v_row.id::TEXT,
    'operationId', v_row.operation_id,
    'agentGrantId', v_row.agent_grant_id::TEXT,
    'grantName', COALESCE(v_row.grant_name, ''),
    'clientId', v_row.client_id,
    'toolName', v_row.tool_name,
    'requiredScope', v_row.required_scope,
    'targetMailboxId', v_row.target_mailbox_id,
    'actionStatus', v_eff_status,
    'summary', v_row.summary,
    'payload', v_row.payload,
    'payloadSha256', v_row.payload_sha256,
    'createdAt', to_char(v_row.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'expiresAt', to_char(v_row.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'decidedAt', CASE WHEN v_row.decided_at IS NULL THEN NULL
                      ELSE to_char(v_row.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') END,
    'resultSummary', v_row.result_summary,
    'errorDetail', v_row.error_detail,
    'grantActive', v_row.grant_active,
    'featureEnabled', v_enabled
  );
END;
$$;

-- Source: sql/reducers/federation_outbox_operation.sql
-- Stable across retries and changes to acked_at. The ordered JSON array keeps
-- field boundaries unambiguous. No stanza or payload is copied to a receipt.
CREATE OR REPLACE FUNCTION public.federation_outbox_operation(p_row public.federation_outbox)
RETURNS uuid LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT substr(encode(sha256(convert_to(jsonb_build_array(
      'setjoin-federation-outbox', p_row.peer_domain, p_row.peer_seq,
      p_row.stanza_id, p_row.content_type, p_row.payload
  )::text, 'UTF8')), 'hex'), 1, 32)::uuid
$$;

ALTER FUNCTION public.federation_outbox_operation(public.federation_outbox) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.federation_outbox_operation(public.federation_outbox) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.federation_outbox_operation(public.federation_outbox) TO setjoin_worker;

-- Source: sql/reducers/federation_ack.sql
-- Acknowledge a single peer outbox frame. The sender bounds the sequence
-- by the highest frame sent. The durable bound also accepts a late duplicate
-- after the reaper has deleted the frame. An out-of-window ACK is BZ202.
--
-- The first transition atomically records the opaque operation ID and moves
-- the peer high-water mark forward. Only peer-matched direct chat messages
-- get a delivered tick. Restamp the message sequence for reconnect replay
-- and send the channel sync notification in the same transaction. Room
-- frames, including spoke messages with a numeric stanza, never get ticks.
CREATE OR REPLACE FUNCTION public.federation_ack(
    p_peer_domain text,
    p_peer_seq    bigint
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_stanza_id    text;
  v_content_type text;
  v_message_id   bigint;
  v_channel_id   bigint;
  v_seq          bigint;
  v_ack_window   bigint;
  v_operation    uuid;
BEGIN
  SELECT GREATEST(
           COALESCE((SELECT last_seq FROM federation_peers
                      WHERE peer_domain = p_peer_domain), 0),
           COALESCE((SELECT MAX(peer_seq) FROM federation_outbox
                      WHERE peer_domain = p_peer_domain), 0)
         ) INTO v_ack_window;

  IF p_peer_seq IS NULL OR p_peer_seq < 0 OR p_peer_seq > v_ack_window THEN
    RAISE EXCEPTION 'federation: ack for peer % names seq % outside the enqueued window (0..%) — forged/future ack refused',
      p_peer_domain, p_peer_seq, v_ack_window
      USING ERRCODE='BZ202',
            HINT='{"type":"conflict","detail":"ack sequence outside the enqueued outbox window"}';
  END IF;

  UPDATE federation_outbox AS o SET acked_at = now()
    WHERE peer_domain = p_peer_domain AND peer_seq = p_peer_seq AND acked_at IS NULL
    RETURNING stanza_id, content_type, public.federation_outbox_operation(o)
         INTO v_stanza_id, v_content_type, v_operation;
  IF NOT FOUND THEN RETURN; END IF;

  -- One receipt per newly acknowledged frame, including non-chat frames
  -- and late acknowledgements below the peer's current high-water mark.
  INSERT INTO public.rust_operation_receipts(operation_id, family, command)
  VALUES (v_operation, 'federation', 'outbox');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing federation outbox receipt'
      USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;

  UPDATE federation_peers SET last_acked_seq = p_peer_seq, updated_at = now()
    WHERE peer_domain = p_peer_domain AND last_acked_seq < p_peer_seq;

  -- Receipt: only on the first (acked_at IS NULL -> acked) transition, and
  -- only for a chat-kind stanza whose id parses as a bigint (defensive —
  -- content_type already guarantees this in practice).
  IF v_content_type = 'application/x-setjoin-chat' THEN
    BEGIN
      v_message_id := v_stanza_id::bigint;
    EXCEPTION WHEN invalid_text_representation THEN
      v_message_id := NULL;
    END;

    IF v_message_id IS NOT NULL THEN
      SELECT m.channel_id INTO v_channel_id
        FROM chat_messages m
        JOIN chat_channels c ON c.id = m.channel_id
       WHERE m.id = v_message_id
         AND c.federated_peer_domain = p_peer_domain;

      IF v_channel_id IS NOT NULL THEN
        UPDATE chat_channels SET change_seq = change_seq + 1
          WHERE id = v_channel_id RETURNING change_seq INTO v_seq;

        UPDATE chat_messages SET seq = v_seq, delivered_at = now()
          WHERE id = v_message_id;

        PERFORM append_chat_change(v_channel_id, v_seq, v_message_id, 'updated');
        PERFORM notify_chat_state(v_channel_id, 'message_delivered', v_message_id, v_seq);
      END IF;
    END IF;
  END IF;
END;
$$;

ALTER FUNCTION public.federation_ack(text,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.federation_ack(text,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.federation_ack(text,bigint) TO setjoin_worker;

-- Source: sql/reducers/webhook_delivery_operation.sql
-- Identify the subscription's exact event without storing its ID or payload
-- in the receipt. A retry under another attempt or lease keeps the same key.
CREATE OR REPLACE FUNCTION public.webhook_delivery_operation(p_row public.webhook_deliveries)
RETURNS uuid LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT substr(encode(sha256(convert_to(jsonb_build_array(
      'setjoin-webhook-dispatch', p_row.subscription_id, p_row.event_id,
      p_row.event_type, p_row.request_body
  )::text, 'UTF8')), 'hex'), 1, 32)::uuid
$$;

ALTER FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) TO setjoin_worker;

-- Source: sql/reducers/webhook_delivery_settle.sql
-- The worker already made its HTTP attempt outside this transaction. Settle
-- only the exact body claimed under a live lease. An attempt with a retryable
-- failure can return to the durable queue without a positive receipt.
CREATE OR REPLACE FUNCTION public.webhook_delivery_settle(
  p_delivery_id bigint,
  p_worker_id uuid,
  p_succeeded boolean,
  p_retryable boolean,
  p_response_code integer,
  p_response_body text,
  p_latency_ms integer,
  p_error text,
  p_operation uuid,
  p_legacy boolean
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_attempt integer;
  v_retry_enabled boolean;
  v_max_retries integer;
  v_event_id text;
  v_status text;
BEGIN
  SELECT d.attempt,s.retry_enabled,s.max_retries,d.event_id
    INTO v_attempt,v_retry_enabled,v_max_retries,v_event_id
    FROM webhook_deliveries d
    JOIN webhook_subscriptions s ON s.id=d.subscription_id
   WHERE d.id=p_delivery_id AND d.lease_owner=p_worker_id
     AND d.status IN ('pending','failed') AND d.attempt>0
     AND public.webhook_delivery_operation(d)=p_operation
   FOR UPDATE OF d;
  IF NOT FOUND THEN RETURN false; END IF;

  -- The existing dispatcher treats an unfollowed redirect as terminal. Only
  -- an actual 2xx response is evidence that the endpoint accepted the POST.
  IF p_succeeded AND (p_response_code IS NULL OR p_response_code NOT BETWEEN 200 AND 399) THEN
    RETURN false;
  END IF;
  v_status := CASE
    WHEN p_succeeded THEN 'success'
    WHEN p_retryable AND (p_legacy OR (v_retry_enabled AND v_attempt<v_max_retries)) THEN 'failed'
    ELSE 'exhausted'
  END;

  UPDATE webhook_deliveries
     SET status=v_status, lease_owner=NULL, lease_expires_at=NULL,
         response_code=p_response_code, response_body=left(p_response_body,1024),
         latency_ms=p_latency_ms,
         error_message=CASE WHEN p_legacy THEN p_error
                            WHEN NOT p_succeeded THEN left(COALESCE(p_error,'delivery failed'),2048) END,
         completed_at=statement_timestamp(),
         next_attempt_at=CASE WHEN NOT p_legacy AND v_status='failed' THEN
           statement_timestamp()
             + interval '1 second' * LEAST(1024,power(2,GREATEST(v_attempt-1,0)))
               * (0.75 + ((hashtextextended(v_event_id,0) & 9223372036854775807) % 51)::numeric/100)
           ELSE next_attempt_at END
   WHERE id=p_delivery_id AND lease_owner=p_worker_id
     AND lease_expires_at>clock_timestamp();
  IF NOT FOUND THEN RETURN false; END IF;

  IF p_succeeded AND p_response_code BETWEEN 200 AND 299 THEN
    INSERT INTO public.rust_operation_receipts(operation_id, family, command)
    VALUES (p_operation, 'webhook', 'dispatch');
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Missing webhook dispatch receipt'
        USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
    END IF;
  END IF;
  RETURN true;
END $$;

ALTER FUNCTION public.webhook_delivery_settle(bigint,uuid,boolean,boolean,integer,text,integer,text,uuid,boolean) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_settle(bigint,uuid,boolean,boolean,integer,text,integer,text,uuid,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_settle(bigint,uuid,boolean,boolean,integer,text,integer,text,uuid,boolean) TO setjoin_worker;

-- Source: sql/reducers/webhook_delivery_complete.sql
-- Preserve the installed eight-argument worker API. New workers also bind
-- the operation observed at claim time in webhook_delivery_settle.
CREATE OR REPLACE FUNCTION public.webhook_delivery_complete(
  p_delivery_id bigint,
  p_worker_id uuid,
  p_succeeded boolean,
  p_retryable boolean,
  p_response_code integer DEFAULT NULL,
  p_response_body text DEFAULT NULL,
  p_latency_ms integer DEFAULT NULL,
  p_error text DEFAULT NULL
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
BEGIN
  RETURN public.webhook_delivery_settle(
    p_delivery_id,p_worker_id,p_succeeded,p_retryable,p_response_code,
    p_response_body,p_latency_ms,p_error,
    (SELECT public.webhook_delivery_operation(d) FROM webhook_deliveries d
      WHERE d.id=p_delivery_id AND d.lease_owner=p_worker_id),
    false);
END $$;

ALTER FUNCTION public.webhook_delivery_complete(bigint,uuid,boolean,boolean,integer,text,integer,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_complete(bigint,uuid,boolean,boolean,integer,text,integer,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.webhook_delivery_complete(bigint,uuid,boolean,boolean,integer,text,integer,text) FROM setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_complete(bigint,uuid,boolean,boolean,integer,text,integer,text) TO setjoin_worker;

-- Source: sql/reducers/webhook_delivery_claim.sql
CREATE OR REPLACE FUNCTION public.webhook_delivery_claim(
  p_worker_id uuid,
  p_limit integer DEFAULT 16,
  p_event_id text DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_rows jsonb;
BEGIN
  IF p_worker_id IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
    RAISE EXCEPTION 'invalid webhook delivery claim' USING ERRCODE='BZ301';
  END IF;

  -- An expired in-flight attempt still consumes the bounded attempt budget.
  -- If retry is disabled (or the total-attempt ceiling was reached), make the
  -- crash residue terminal instead of leaving it pending forever or reclaiming
  -- it without limit.
  UPDATE webhook_deliveries d
     SET status='exhausted',lease_owner=NULL,lease_expires_at=NULL,
         completed_at=statement_timestamp(),error_message='delivery lease expired'
    FROM webhook_subscriptions s
   WHERE s.id=d.subscription_id AND d.status='pending' AND d.attempt>0
     AND d.lease_expires_at<statement_timestamp()
     AND (NOT s.retry_enabled OR d.attempt>=s.max_retries);

  WITH candidates AS (
    SELECT d.id
      FROM webhook_deliveries d
      JOIN webhook_subscriptions s ON s.id=d.subscription_id
     WHERE s.is_active
       AND (p_event_id IS NULL OR d.event_id=p_event_id)
       AND d.next_attempt_at<=statement_timestamp()
       AND (d.lease_owner IS NULL OR d.lease_expires_at<statement_timestamp())
       AND (
         (d.status='pending' AND (d.attempt=0 OR (
           d.lease_owner IS NOT NULL AND d.lease_expires_at<statement_timestamp()
           AND s.retry_enabled AND d.attempt<s.max_retries
         )))
         OR (d.status='failed' AND s.retry_enabled AND d.attempt<s.max_retries)
       )
     ORDER BY d.next_attempt_at,d.id
     FOR UPDATE OF d SKIP LOCKED LIMIT p_limit
  ), claimed AS (
    UPDATE webhook_deliveries d
       SET lease_owner=p_worker_id,
           lease_expires_at=statement_timestamp()+interval '45 seconds',
           attempt=d.attempt+1
      FROM candidates c
     WHERE d.id=c.id
    RETURNING d.id,d.subscription_id,d.event_id,d.event_type,d.request_body,d.attempt,
              public.webhook_delivery_operation(d) AS operation
  )
  SELECT COALESCE(jsonb_agg(
           to_jsonb(claimed)
           -- The dispatcher opens the sealed signing secret per attempt.
           -- The claim never contains the secret or the key envelope.
           || jsonb_build_object('url',s.url)
           ORDER BY claimed.id
         ),'[]'::jsonb)
    INTO v_rows
    FROM claimed
    JOIN webhook_subscriptions s ON s.id=claimed.subscription_id;
  RETURN v_rows;
END $$;

ALTER FUNCTION public.webhook_delivery_claim(uuid,integer,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_claim(uuid,integer,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.webhook_delivery_claim(uuid,integer,text) FROM setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_claim(uuid,integer,text) TO setjoin_worker;

DO $worker_schema$
BEGIN
    IF current_setting('setjoin.v335_create_grant')='yes' THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$worker_schema$;

INSERT INTO public.schema_migrations(version,applied_at) VALUES (335,transaction_timestamp())
ON CONFLICT (version) DO NOTHING;
