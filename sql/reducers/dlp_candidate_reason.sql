-- dlp_check's first-hit precedence and PostgreSQL POSIX / LIKE semantics,
-- without its persisted policy loop, timeout override or diagnostic text.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.dlp_candidate_reason(
    p_regex_patterns text[], p_keywords text[], p_min_confidence real,
    p_blocked_file_types text[], p_max_attachment_size bigint,
    p_subject text, p_body_text text, p_body_html text, p_attachments jsonb
) RETURNS text LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_content text;
    v_pattern text;
    v_hits integer;
    v_file jsonb;
BEGIN
    IF cardinality(p_regex_patterns) > 0 OR cardinality(p_keywords) > 0 THEN
        v_content := lower(COALESCE(p_subject,'') || ' ' || COALESCE(p_body_text,'')
            || ' ' || COALESCE(p_body_html,''));
        FOREACH v_pattern IN ARRAY p_regex_patterns LOOP
            IF v_content ~* v_pattern THEN
                RETURN 'regex';
            END IF;
        END LOOP;
        IF cardinality(p_keywords) > 0 THEN
            SELECT count(*) INTO v_hits FROM unnest(p_keywords) k
             WHERE v_content LIKE '%' || lower(k) || '%';
            IF v_hits::real / cardinality(p_keywords) >= p_min_confidence THEN
                RETURN 'keywords';
            END IF;
        END IF;
    END IF;
    FOR v_file IN SELECT value FROM jsonb_array_elements(p_attachments) LOOP
        IF EXISTS (SELECT 1 FROM unnest(p_blocked_file_types) ext
                    WHERE lower(v_file->>'filename') LIKE '%.' || lower(ext)) THEN
            RETURN 'attachment_type';
        END IF;
        IF p_max_attachment_size > 0 AND (v_file->>'size_bytes')::bigint > p_max_attachment_size THEN
            RETURN 'attachment_size';
        END IF;
    END LOOP;
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.dlp_candidate_reason(text[],text[],real,text[],bigint,text,text,text,jsonb)
    FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.dlp_candidate_reason(text[],text[],real,text[],bigint,text,text,text,jsonb)
    TO setjoin_worker;
