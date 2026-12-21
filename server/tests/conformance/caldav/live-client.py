#!/usr/bin/env python3
"""Exercise python-caldav discovery, queries and a complete event lifecycle."""

import json
import sys

import caldav

base = sys.argv[1]
assert caldav.__version__ == "3.7.0"
outcomes = []


def connect():
    return caldav.DAVClient(
        url=base + "/caldav/",
        headers={
            "Host": "mail.test",
            "Origin": "http://mail.test",
            "Accept-Encoding": "identity",
            "X-Request-ID": "dav-http",
        },
        require_tls=False,
        timeout=20,
        rate_limit_handle=False,
    )


def operation(name, action):
    try:
        result = action()
        count = len(result) if isinstance(result, list) else None
        outcomes.append([name, "ok", count])
        return result
    except Exception as exc:  # noqa: BLE001 - Rust asserts each client exception by type
        # Rust checks every operation, including client exceptions. Keep host
        # addresses and private request fields out of assertion output.
        outcomes.append([name, type(exc).__name__, None])
        return None


client = connect()
principal = operation("discover-principal", lambda: client.principal())
if principal is not None:
    operation("discover-calendars", lambda: principal.calendars())
client.close()

client = connect()
calendar = caldav.Calendar(client=client, url=base + "/caldav/994261/")
operation("configured-calendar-name", calendar.get_display_name)
ical = (
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//CAL4 Real Client//EN\r\n"
    "BEGIN:VEVENT\r\nUID:cal4-client\r\nDTSTAMP:21000101T000000Z\r\n"
    "DTSTART:21000102T100000Z\r\nDTEND:21000102T110000Z\r\n"
    "SUMMARY:Real client round trip\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)
event = operation("create-event", lambda: calendar.save_event(ical))
if event is not None:
    operation("fetch-event", lambda: event.load())
    operation("query-events", lambda: calendar.search(event=True))
    operation("lookup-uid", lambda: calendar.event_by_uid("cal4-client"))
    event.data = ical.replace("Real client round trip", "Real client updated")
    operation("update-event", lambda: event.save())
    operation("delete-event", event.delete)

client.close()
print(json.dumps(outcomes))
