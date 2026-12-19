-- Frozen Go's contacts import statements (`migration.contactStore.insert` /
-- `.upsert`): one INSERT .. SELECT whose WHERE re-checks that the gate-verified
-- owner mailbox owns the target book (R3), optionally with the ON CONFLICT
-- upsert that regenerates the etag in the same statement. Returns Go's
-- RowsAffected (0 = the book is not owned by p_owner). Go runs each row on its
-- own pool call without a tenant GUC, so the change journal's best-effort write
-- is skipped under forced RLS exactly as before; the caller mirrors that and
-- carries no receipt. Follow-up: fold into the canonical contact reducer.
CREATE OR REPLACE FUNCTION rust_contacts_import_write(
 p_owner bigint, p_book bigint, p_uid text, p_display text, p_first text, p_last text,
 p_company text, p_title text, p_emails text, p_phones text, p_urls text, p_impps text,
 p_addresses text, p_notes text, p_birthday text, p_anniversary text, p_upsert boolean
) RETURNS bigint LANGUAGE plpgsql VOLATILE AS $$
DECLARE
 v_rows bigint;
BEGIN
 PERFORM 1 FROM mailboxes WHERE id = p_owner FOR KEY SHARE;
 PERFORM 1 FROM addressbooks WHERE id = p_book AND mailbox_id = p_owner FOR SHARE;
 IF NOT FOUND THEN
  RETURN 0;
 END IF;
 IF p_upsert THEN
  INSERT INTO contacts (addressbook_id, vcard_uid, display_name, first_name, last_name,
    company, job_title, emails, phones, urls, instant_msgs, addresses, notes, birthday, anniversary)
  SELECT p_book, p_uid, p_display, p_first, p_last, p_company, p_title,
         p_emails::jsonb, p_phones::jsonb, p_urls::jsonb, p_impps::jsonb, p_addresses::jsonb,
         p_notes, p_birthday::date, p_anniversary::date
   WHERE EXISTS (SELECT 1 FROM addressbooks ab WHERE ab.id = p_book AND ab.mailbox_id = p_owner)
  ON CONFLICT (addressbook_id, vcard_uid) DO UPDATE SET
    display_name = EXCLUDED.display_name, first_name = EXCLUDED.first_name,
    last_name = EXCLUDED.last_name, company = EXCLUDED.company,
    job_title = EXCLUDED.job_title, emails = EXCLUDED.emails, phones = EXCLUDED.phones,
    urls = EXCLUDED.urls, instant_msgs = EXCLUDED.instant_msgs,
    addresses = EXCLUDED.addresses, notes = EXCLUDED.notes, birthday = EXCLUDED.birthday,
    anniversary = EXCLUDED.anniversary, updated_at = now(),
    etag = encode(digest(contacts.vcard_uid || now()::TEXT, 'md5'), 'hex');
 ELSE
  INSERT INTO contacts (addressbook_id, vcard_uid, display_name, first_name, last_name,
    company, job_title, emails, phones, urls, instant_msgs, addresses, notes, birthday, anniversary)
  SELECT p_book, p_uid, p_display, p_first, p_last, p_company, p_title,
         p_emails::jsonb, p_phones::jsonb, p_urls::jsonb, p_impps::jsonb, p_addresses::jsonb,
         p_notes, p_birthday::date, p_anniversary::date
   WHERE EXISTS (SELECT 1 FROM addressbooks ab WHERE ab.id = p_book AND ab.mailbox_id = p_owner);
 END IF;
 GET DIAGNOSTICS v_rows = ROW_COUNT;
 RETURN v_rows;
END;
$$;

-- 18-arg atomic import mode overload (no defaults). Preserves the 17-arg body
-- above for the previous runtime during additive activation. Rejects NULL mode
-- flags or both true (BZ040). In replace mode, executes the existing
-- owner/book/UID remove and 17-arg insert in one statement/transaction, raising
-- BZ010 to roll back the delete if a removed row was not replaced by exactly
-- one inserted row.
CREATE OR REPLACE FUNCTION rust_contacts_import_write(
 p_owner bigint, p_book bigint, p_uid text, p_display text, p_first text, p_last text,
 p_company text, p_title text, p_emails text, p_phones text, p_urls text, p_impps text,
 p_addresses text, p_notes text, p_birthday text, p_anniversary text,
 p_upsert boolean, p_replace boolean
) RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
 v_removed bigint;
 v_written bigint;
BEGIN
 IF p_upsert IS NULL OR p_replace IS NULL OR (p_upsert AND p_replace) THEN
  RAISE EXCEPTION 'Invalid contact import write mode'
   USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
 END IF;
 IF NOT p_replace THEN
  RETURN rust_contacts_import_write(
   p_owner, p_book, p_uid, p_display, p_first, p_last,
   p_company, p_title, p_emails, p_phones, p_urls, p_impps,
   p_addresses, p_notes, p_birthday, p_anniversary, p_upsert
  );
 END IF;
 v_removed := rust_contacts_import_remove(p_owner, p_book, p_uid);
 v_written := rust_contacts_import_write(
  p_owner, p_book, p_uid, p_display, p_first, p_last,
  p_company, p_title, p_emails, p_phones, p_urls, p_impps,
  p_addresses, p_notes, p_birthday, p_anniversary, false
 );
 IF v_removed > 0 AND v_written <> 1 THEN
  RAISE EXCEPTION 'Atomic contact replacement deleted % row(s) but wrote % row(s)',
   v_removed, v_written USING ERRCODE = 'BZ010';
 END IF;
 RETURN v_written;
END;
$$;

REVOKE ALL ON FUNCTION public.rust_contacts_import_write(
 bigint, bigint, text, text, text, text, text, text, text, text, text, text,
 text, text, text, text, boolean, boolean
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rust_contacts_import_write(
 bigint, bigint, text, text, text, text, text, text, text, text, text, text,
 text, text, text, text, boolean, boolean
) TO setjoin_app, setjoin_worker;
