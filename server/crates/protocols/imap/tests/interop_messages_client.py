#!/usr/bin/env python3
"""Third-party IMAP client (CPython imaplib) for the message commands (#344),
run inside the owned interop image against the plaintext Rust socket. Prints one
JSON object. argv: plain_port."""

import imaplib
import json
import sys

c = imaplib.IMAP4("127.0.0.1", int(sys.argv[1]))
out = {}


def text(items):
    return [
        i.decode() if isinstance(i, bytes) else repr(i) for i in items if i is not None
    ]


def search_result(reply):
    # Ordinary imaplib callers receive bytes directly, including b"" for no hits.
    typ, data = reply
    return [typ] + [item.decode() for item in data]


out["login"] = c.login("alice@imap2.test", "imap2-app-token-alice")[0]
out["select"] = c.select("INBOX")[0]
typ, data = c.fetch("1:2", "(FLAGS)")
out["fetch"] = [typ] + text(data)
typ, data = c.uid("FETCH", "11", "(UID)")
out["uid_fetch"] = [typ] + text(data)
out["search_unseen"] = search_result(c.search(None, "UNSEEN"))
out["uid_search_from"] = search_result(c.uid("SEARCH", "FROM", "example.org"))
out["search_subject"] = search_result(c.search(None, "SUBJECT", '"needle"'))
out["search_empty"] = search_result(c.search(None, "SUBJECT", '"Bob private"'))
out["uid_search_empty"] = search_result(c.uid("SEARCH", "SUBJECT", '"Bob private"'))
typ, data = c.store("1", "+FLAGS", "(\\Flagged)")
out["store_add"] = [typ] + text(data)
typ, data = c.uid("STORE", "5", "FLAGS", "(\\Seen \\Answered)")
out["uid_store_replace"] = [typ] + text(data)
typ, data = c.store("3", "+FLAGS.SILENT", "(\\Deleted)")
out["store_silent"] = [typ] + text(data)
out["search_deleted_now"] = search_result(c.search(None, "DELETED"))
out["search_undeleted"] = search_result(c.uid("SEARCH", "UNDELETED"))
out["fetch_missing"] = [c.fetch("99", "(FLAGS)")[0]]
out["store_bad"] = None
try:
    c.store("x", "+FLAGS", "(\\Seen)")
except imaplib.IMAP4.error as e:
    out["store_bad"] = str(e)
out["logout"] = c.logout()[0]
print(json.dumps(out))
