# Server Parser Fuzz Harness (`cargo-fuzz`)

Standalone fuzzing workspace (`[workspace]`, excluded from `server/Cargo.toml` and
`server/deny.toml`) targeting Setjoin's untrusted-input parsers via `libfuzzer-sys`.

## Fuzz targets & seed corpora

| Target | Crate | Seed corpus | Regression test location |
| --- | --- | --- | --- |
| `mime_parsers` | `setjoin-mime` | `corpus/mime_parsers/` | `server/crates/mime/src/proptest_test.rs` (`mod fuzz_regressions`) |
| `certificates_pem` | `setjoin-certificates` | `corpus/certificates_pem/` | `server/crates/certificates/src/proptest_test.rs` (`mod fuzz_regressions`) |
| `calendar_ics_rrule` | `setjoin-calendar-format` | `corpus/calendar_ics_rrule/` | `server/crates/calendar-format/src/proptest_test.rs` (`mod fuzz_regressions`) |
| `contracts_wire` | `setjoin-contracts` | `corpus/contracts_wire/` | `server/crates/contracts/src/proptest_test.rs` (`mod fuzz_regressions`) |
| `smtp_smime` | `setjoin-smtp` | `corpus/smtp_smime/` | `server/crates/protocols/smtp/src/proptest_test.rs` (`mod fuzz_regressions`) |
| `saml_acs` | `setjoin-identity` | `corpus/saml_acs/` | `server/crates/domains/identity/src/proptest_test.rs` (`mod fuzz_regressions`) |

## Compile check (stable toolchain)

```bash
cd server/fuzz
CARGO_TARGET_DIR=/home/cat/setjoin-target-fuzz CARGO_BUILD_JOBS=8 CARGO_INCREMENTAL=0 cargo check
```

## Bounded fuzz run (CI / local nightly)

```bash
cd server/fuzz
cargo +nightly fuzz run mime_parsers corpus/mime_parsers -- -max_total_time=60 -timeout=10
```

## Crash-promotion workflow (reproducer -> blocking `cargo test`)

When the weekly assurance workflow (`weekly-assurance.yml`) or a local run surfaces a
crash artifact under `server/fuzz/artifacts/<target>/crash-<sha1>`:

1. **Minimize the reproducer** locally without committing raw scratch artifacts:
   ```bash
   cd server/fuzz
   cargo +nightly fuzz tmin <target> artifacts/<target>/crash-<sha1>
   ```
2. **Promote into a permanent `cargo test` regression** in the owning parser crate's
   `src/proptest_test.rs` inside `mod fuzz_regressions` (for example,
   `server/crates/mime/src/proptest_test.rs`), embedding the minimal byte/string input
   as a `const` / literal in a deterministic `#[test]` with a comment naming the crash
   hash or issue.
3. **Fix the underlying parser bug** (returning `Err` / `None` cleanly instead of
   panicking, overflowing, or OOMing) and verify both:
   ```bash
   cd server
   cargo test --locked -p <owning-crate>
   ```
   and re-run the minimized crash input via `cargo +nightly fuzz run <target> <artifact>`
   to confirm it no longer crashes.
