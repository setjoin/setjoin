-- One outbound SMTP envelope mailbox, shared by incoming delivery and the admin writer.
CREATE OR REPLACE FUNCTION rule_forwarding_address_valid(p_address JSONB) RETURNS BOOLEAN
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    v_address TEXT := p_address #>> '{}';
BEGIN
    RETURN NOT (jsonb_typeof(p_address) IS DISTINCT FROM 'string'
         OR v_address COLLATE "C" ~ '[^[:print:]]'
         OR v_address ~ '\{\{[^{}]+\}\}'
         OR octet_length(v_address) > 254
         OR octet_length(regexp_replace(v_address, '@[^@]+$', '')) > 64
         OR v_address !~ $addr$(?x)^
           ( [[:alnum:]!#$%&'*+/=?^_`{|}~-]+ ( \. [[:alnum:]!#$%&'*+/=?^_`{|}~-]+ )*
             | " ( [^"\\[:cntrl:]] | \\ [[:print:]] )* " )
           @ [[:alnum:]] ( [[:alnum:]-]{0,61} [[:alnum:]] )?
             ( \. [[:alnum:]] ( [[:alnum:]-]{0,61} [[:alnum:]] )? )*
           $ $addr$);
END;
$$;
