-- Deliver the invitation expiry calculation to existing installations (#760).
BEGIN;
SET LOCAL search_path = public, pg_catalog;

-- Source: sql/reducers/rust_guest_invite.sql
CREATE OR REPLACE FUNCTION rust_guest_invite_prepare(p_creator bigint,p_guest bigint,p_hash text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE AS $$
DECLARE
 v_host bigint; v_guest_expiry timestamptz; v_email text; v_org text;
 v_from text; v_base text; v_raw_ttl text; v_ttl bigint:=7;
 v_expiry timestamptz; v_invite bigint; v_recipient text;
BEGIN
 SELECT value #>> '{}' INTO v_raw_ttl FROM system_config WHERE key='guest.invite_ttl_days';
 IF FOUND THEN
  IF v_raw_ttl IS NULL OR v_raw_ttl !~ '^[+-]?[0-9]+$' THEN RAISE EXCEPTION 'invalid guest invite TTL'; END IF;
  v_ttl:=v_raw_ttl::bigint;
  IF v_ttl<=0 THEN RAISE EXCEPTION 'invalid guest invite TTL'; END IF;
 END IF;
 SELECT ga.host_domain_id,ga.expires_at,creator.email,d.name,
  COALESCE(NULLIF((SELECT value #>> '{}' FROM system_config WHERE key='mail.default_sender'),''),'noreply@'||d.name),
  COALESCE(NULLIF((SELECT value #>> '{}' FROM system_config WHERE key='authserver.public_url'),''),''),ga.invited_email
 INTO STRICT v_host,v_guest_expiry,v_email,v_org,v_from,v_base,v_recipient
 FROM guest_accounts ga JOIN domains d ON d.id=ga.host_domain_id
 JOIN users creator ON creator.id=p_creator WHERE ga.user_id=p_guest;
 -- Fixed 24-hour periods span DST boundaries without changing length.
 -- Out-of-range arithmetic aborts the command before it can issue mail.
 v_expiry:=clock_timestamp()+v_ttl*interval '24 hours';
 IF v_guest_expiry IS NOT NULL AND v_guest_expiry<v_expiry THEN v_expiry:=v_guest_expiry; END IF;
 v_invite:=guest_invite_create(p_creator,p_guest,p_hash,v_host,v_email,v_expiry);
 RETURN jsonb_build_object('guest',p_guest,'invite',v_invite,'expires',v_expiry,
  'from',v_from,'org',v_org,'base',v_base,'ttl',v_ttl,'email',v_recipient);
END;
$$;
CREATE OR REPLACE FUNCTION rust_guest_invite(
 p_actor bigint,p_email text,p_name text,p_expiry timestamptz,p_profile bigint,p_hash text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE AS $$
DECLARE v_profile jsonb;v_result jsonb;v_guest bigint;v_days integer;
BEGIN
 IF EXISTS(SELECT 1 FROM guest_invite_domains)
  AND NOT EXISTS(SELECT 1 FROM guest_invite_domains WHERE domain=lower(split_part(p_email,'@',2))) THEN
  RETURN jsonb_build_object('blocked',true);
 END IF;
 IF p_profile IS NOT NULL THEN
  v_profile:=guest_profile_invite_snapshot(p_actor,p_profile);
  IF p_expiry IS NULL THEN
   v_days:=(v_profile->>'defaultExpiryDays')::integer;
   IF v_days IS NOT NULL THEN
    p_expiry:=clock_timestamp()+v_days*interval '24 hours';
   END IF;
  END IF;
 END IF;
 v_result:=provision_account(p_email=>p_email,p_display_name=>NULLIF(p_name,''),
  p_guest=>true,p_invited_by=>p_actor,p_guest_expires_at=>p_expiry,p_actor=>p_actor);
 v_guest:=(v_result->>'user_id')::bigint;
 IF p_profile IS NOT NULL THEN PERFORM guest_profile_apply(p_actor,v_guest,p_profile); END IF;
 RETURN rust_guest_invite_prepare(p_actor,v_guest,p_hash);
END;
$$;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (331, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;
