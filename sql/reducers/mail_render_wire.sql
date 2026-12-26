CREATE OR REPLACE FUNCTION public.mail_render_wire(
  p_raw text, p_identity jsonb
) RETURNS text LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_sep text := substring(p_raw FROM E'\\r?\\n\\r?\\n');
  v_at integer := strpos(p_raw,v_sep);
  v_line text;
  v_drop boolean := false;
  v_header text;
BEGIN
  IF v_sep IS NULL THEN
    RAISE EXCEPTION 'Unverified delegated wire' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  v_header := 'From: "'||replace(replace(public.email_header_value(p_identity->>'wire_from_name'),
    chr(92),chr(92)||chr(92)),'"',chr(92)||'"')||'" <'||public.email_header_value(p_identity->>'wire_from')||E'>\r\n';
  IF p_identity->>'sender_addr' IS NOT NULL THEN
    v_header := v_header||'Sender: '||public.email_header_value(p_identity->>'sender_addr')||E'\r\n';
  END IF;
  FOREACH v_line IN ARRAY string_to_array(replace(left(p_raw,v_at-1),E'\r\n',E'\n'),E'\n') LOOP
    IF v_line ~ E'[\r\n]' THEN
      RAISE EXCEPTION 'Invalid wire header' USING ERRCODE='BZ301';
    END IF;
    IF v_line !~ '^[[:blank:]]' THEN
      v_drop := v_line ~* '^(from|sender|bcc|resent-[^:]*|return-path|disposition-notification-to)[[:blank:]]*:';
    END IF;
    IF NOT v_drop THEN v_header := v_header||v_line||E'\r\n'; END IF;
  END LOOP;
  RETURN v_header||E'\r\n'||substr(p_raw,v_at+length(v_sep));
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_render_wire(text,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_render_wire(text,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_render_wire(text,jsonb) TO setjoin_worker;
