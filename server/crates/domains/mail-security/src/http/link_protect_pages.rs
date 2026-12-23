//! Link protection notices retain the original placeholder order and UTF-8 lengths for HTTP framing.
//! `{URL}` is the HTML-escaped destination, `{TOKEN}` the raw token text (as Go does).
pub const BLOCK: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Blocked Link</title>
<style>
body {
    box-sizing: border-box;
    margin: 0;
    padding: 12px;
    display: flex;
    min-height: 100vh;
    font: 1rem/1.5 system-ui, sans-serif;
    color: #fff;
    background: #000;
}
main {
    flex: 0 1 32rem;
    min-width: 0;
    margin: auto;
    color-scheme: dark;
    padding: clamp(16px, 5vw, 40px);
    background: #111;
    border: 1px solid #303030;
    border-radius: 1em;
    text-align: center;
    overflow-wrap: anywhere;
}
.icon {
    font-size: 40px;
    line-height: 1;
}
h1 {
    color: #d289ff;
    font-size: 1.5rem;
    line-height: 1.2;
    margin: 12px 0;
    text-wrap: balance;
}
p {
    color: #cfcfd6;
    margin: 0;
}
h2 {
    font-size: 1rem;
    margin: 24px 0 8px;
    text-align: left;
}
.url-box {
    background: #202020;
    border: 1px solid #404040;
    border-radius: 8px;
    padding: 12px;
    text-align: left;
    direction: ltr;
    font: 1rem/1.5 ui-monospace, monospace;
    white-space: pre-wrap;
    unicode-bidi: isolate;
}
</style>
</head>
<body>
<main>
<div class="icon" aria-hidden="true">&#x1F6AB;</div>
<h1>This link has been blocked</h1>
<p>The destination was flagged as malicious by our security systems. Your account and data have not been compromised.</p>
<h2>Destination</h2>
<div class="url-box">{URL}</div>
</main>
</body>
</html>"####;
pub const WARN: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Warning — Unverified Link</title>
<style>
body {
    box-sizing: border-box;
    margin: 0;
    padding: 12px;
    display: flex;
    min-height: 100vh;
    font: 1rem/1.5 system-ui, sans-serif;
    color: #fff;
    background: #000;
}
main {
    flex: 0 1 32rem;
    min-width: 0;
    margin: auto;
    color-scheme: dark;
    padding: clamp(16px, 5vw, 40px);
    background: #111;
    border: 1px solid #303030;
    border-radius: 1em;
    text-align: center;
    overflow-wrap: anywhere;
}
.icon {
    font-size: 40px;
    line-height: 1;
}
h1 {
    color: #ffae38;
    font-size: 1.5rem;
    line-height: 1.2;
    margin: 12px 0;
    text-wrap: balance;
}
p {
    color: #cfcfd6;
    margin: 0;
}
h2 {
    font-size: 1rem;
    margin: 24px 0 8px;
    text-align: left;
}
.url-box {
    background: #202020;
    border: 1px solid #404040;
    border-radius: 8px;
    padding: 12px;
    text-align: left;
    direction: ltr;
    font: 1rem/1.5 ui-monospace, monospace;
    white-space: pre-wrap;
    unicode-bidi: isolate;
}
a {
    display: inline-block; margin-top: 24px;
    padding: 12px 32px; border: 2px solid #ffae38;
    border-radius: 8px;
    background: #ffae38; color: #000;
    text-decoration: none; font-weight: 600;
}
a:hover { background: #ffc261; }
a:focus { outline: 3px solid #fff; outline-offset: 4px; }
@media (forced-colors: active) {
    a:focus { outline-color: Highlight; }
}
</style>
</head>
<body>
<main>
<div class="icon" aria-hidden="true">&#x26A0;&#xFE0F;</div>
<h1>Unverified Link</h1>
<p>Our security systems could not verify the safety of this destination. It may be safe, or it may be a phishing or malware site. Proceed with caution.</p>
<h2>Destination</h2>
<div class="url-box">{URL}</div>
<a class="btn-continue" href="/link-protect?token={TOKEN}&confirm=1">Continue</a>
</main>
</body>
</html>"####;
