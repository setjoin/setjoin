CREATE OR REPLACE FUNCTION public.mail_render_wire(
  p_raw text, p_identity jsonb
) RETURNS text LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_at integer := strpos(p_raw,E'\r\n\r\n');
  v_line text;
  v_drop boolean := false;
  v_header text;
BEGIN
  IF v_at=0 THEN
    -- Opaque references have already gone through the MIME preparation path.
    RETURN p_raw;
  END IF;
  v_header := 'From: "'||replace(replace(public.email_header_value(p_identity->>'wire_from_name'),
    chr(92),chr(92)||chr(92)),'"',chr(92)||'"')||'" <'||public.email_header_value(p_identity->>'wire_from')||E'>\r\n';
  IF p_identity->>'sender_addr' IS NOT NULL THEN
    v_header := v_header||'Sender: '||public.email_header_value(p_identity->>'sender_addr')||E'\r\n';
  END IF;
  FOREACH v_line IN ARRAY string_to_array(left(p_raw,v_at-1),E'\r\n') LOOP
    IF v_line ~ E'[\r\n]' THEN
      RAISE EXCEPTION 'Invalid wire header' USING ERRCODE='BZ301';
    END IF;
    IF v_line !~ '^[[:blank:]]' THEN
      v_drop := v_line ~* '^(from|sender|bcc|resent-from|resent-sender|resent-bcc|return-path|disposition-notification-to)[[:blank:]]*:';
    END IF;
    IF NOT v_drop THEN v_header := v_header||v_line||E'\r\n'; END IF;
  END LOOP;
  RETURN v_header||substr(p_raw,v_at+2);
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_render_wire(text,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_render_wire(text,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_render_wire(text,jsonb) TO setjoin_worker;
