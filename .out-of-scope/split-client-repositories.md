# Split Platform-Native Clients into Separate Repositories

Setjoin keeps all platform-native client shells and shared client Rust crates under `clients/` in the main monorepo rather than splitting them into separate repositories.

## Why this is out of scope

After Go deletion (`#142`, [ARCH-031](../docs/adr/ARCH-031-go-is-deleted.md)) and the `#577` repository layout reorganization, `clients/` is tightly coupled to `webmail/`, `server/`, and repo-wide structural guards:

- **Single WebView UI packaging:** Both `clients/desktop/electron/electron-builder.yml` and `clients/desktop/src-tauri/tauri.conf.json` (the iOS/Android mobile host per `ARCH-013`) package `webmail/build` directly.
- **Cross-package TypeScript and DDL source sharing:** Electron (`clients/desktop/electron/`) bundles modules directly from `webmail/src/lib/drive/sync/`, `webmail/src/lib/sync/core/` (`SyncCoordinator`), and `webmail/src/lib/native/`, while `clients/rust/offline-core/tests/store_test.rs` embeds `webmail/src/lib/offline/migrations.ts` at compile time.
- **Atomic cross-tree conformance gates:** `scripts/guards/check-native-contract-conformance.sh`, `check-mam-lifecycle-conformance.sh`, `check-clients-licenses.sh`, and `check-cargo-supply-chain.sh` verify `window.setjoinNative`, MAM lifecycle states, toggle registries, and ECIES vectors in lockstep across `clients/`, `webmail/`, and `server/`.
- **Licensing and publishing constraints:** Under `PolyForm-Noncommercial-1.0.0`, all 7 first-party `clients/rust/` crates keep `publish = false` and `clients/deny.toml` bans git dependencies (`check-cargo-supply-chain.sh`). Splitting repositories would force a parallel package-distribution and version-skew system where path-filtered CI (`.github/workflows/clients.yml`) already isolates client runs.

See [ARCH-011](../docs/adr/ARCH-011-repository-layout.md) for the reaffirmed monorepo decision.

## Prior requests

- `#336`: "Consider later: split the platform-native clients into separate repositories"
