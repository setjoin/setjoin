-- #420/#296: worker-only global feed authority. Invalid CIDRs are skipped
-- before replacing existing rows so malformed entries never abort the
-- transaction or wipe the last good snapshot.
CREATE OR REPLACE FUNCTION rust_threat_feed_replace(p_cidrs text[])
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_cidr  text;
    v_inet  inet;
    v_valid inet[] := ARRAY[]::inet[];
BEGIN
    IF p_cidrs IS NULL OR cardinality(p_cidrs) = 0 THEN RETURN; END IF;
    FOREACH v_cidr IN ARRAY p_cidrs LOOP
        IF v_cidr IS NULL OR btrim(v_cidr) = '' THEN
            CONTINUE;
        END IF;
        BEGIN
            v_inet := v_cidr::inet;
            v_valid := array_append(v_valid, v_inet);
        EXCEPTION WHEN invalid_text_representation THEN
            CONTINUE;
        END;
    END LOOP;
    IF cardinality(v_valid) = 0 THEN RETURN; END IF;
    DELETE FROM threat_feed_blocks;
    FOREACH v_inet IN ARRAY v_valid LOOP
        INSERT INTO threat_feed_blocks(cidr,source,added_at)
        VALUES(v_inet,'spamhaus-drop',date_trunc('second',now()))
        ON CONFLICT(cidr) DO NOTHING;
    END LOOP;
END;
$$;
REVOKE ALL ON FUNCTION rust_threat_feed_replace(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION rust_threat_feed_replace(text[]) TO setjoin_worker;
