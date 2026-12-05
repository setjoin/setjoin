# clients/rust/refs — vendored platform references (offline)

Curated, offline references for platform key-custody work, so the build
doesn't hit the network.

| Dir / file | Source (pinned) | Why |
|------------|-----------------|-----|
| `platform-biometric-apis.md` | — (curated) | Platform cheatsheet: macOS/Apple Keychain + Windows TPM constants + methods, with canonical doc links for refresh |
| `ios-security-framework/` | github.com/kornelski/rust-security-framework @ `df2c535` | The Rust Keychain / `SecAccessControl` binding our macOS `SecureStore` (`apple.rs`) calls (`src/access_control.rs`, `src/key.rs`) |

## Not vendored (proprietary HTML, not clonable — links in the cheatsheet)
Apple Developer docs (developer.apple.com) have no clonable git repo. The
cheatsheet captures the load-bearing API facts + canonical links; refresh those
pages via the links when an API detail is in doubt.

## Refresh
```bash
git clone --depth 1 https://github.com/kornelski/rust-security-framework.git /tmp/sf
# rsync *.rs back in, bump the pinned SHA above
```
