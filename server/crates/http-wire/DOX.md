# HTTP wire representations

The gateway and standalone auth process share the Problem encoder. Domain crates and calendar-format use the JSON encoders, and asrbot, auth, and gateway use the HTML text escaper. The Problem builder preserves the field order, Go status titles, HTML escaping and trailing newline described in the [workspace contract](../../DOX.md#problem-bodies-364-394). JMAP and middleware retain their separate wire representations.

Replacing a response body preserves its status and headers. Hyper receives a fixed-length body for the replacement, including bodies larger than 2 KiB. The HTTP/1 regression test covers GET and HEAD on both sides of that boundary.
