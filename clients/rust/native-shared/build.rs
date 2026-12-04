//! Host test-lane link setup (D-CLIENTS-RUST-OHOS-NATIVE-002).
//!
//! `native-shared` is an rlib-only crate whose purpose is executing the shared
//! implementation's unit tests on the build host. The test executable links
//! napi-rs runtime objects that reference Node-API symbols which exist only in
//! the embedding runtime (Electron / ArkTS ArkWeb). The tests never CALL into
//! the JS runtime — they construct and drop plain `napi::Error`/`Buffer`
//! values — so those symbols are never dereferenced here, exactly as the
//! production cdylibs rely on dynamic lookup inside their host processes.
//! `napi_build::setup()` covers cdylib targets via `rustc-cdylib-link-arg`;
//! the unit-test executable needs the equivalent passed for executables.

fn main() {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    match os.as_str() {
        // ld: leave Node-API symbols unresolved; they resolve at load time in
        // the embedding runtime, never in this test binary.
        "macos" => println!("cargo:rustc-link-arg=-Wl,-undefined,dynamic_lookup"),
        "linux" => {
            println!("cargo:rustc-link-arg=-Wl,--unresolved-symbols=ignore-all");
            println!("cargo:rustc-link-arg=-Wl,-z,lazy");
            // Ubuntu 24.04+ emits R_X86_64_GLOB_DAT for address-taken napi_*
            // externs, which ld.so eagerly resolves at startup even under -z lazy.
            // Define them to 0 at link time for the host test binary (tests never
            // call into a JS runtime).
            for sym in [
                "napi_call_threadsafe_function",
                "napi_create_error",
                "napi_create_string_utf8",
                "napi_delete_reference",
                "napi_get_and_clear_last_exception",
                "napi_get_reference_value",
                "napi_is_error",
                "napi_is_exception_pending",
                "napi_reference_unref",
                "napi_set_named_property",
                "napi_throw",
            ] {
                println!("cargo:rustc-link-arg=-Wl,--defsym={sym}=0");
            }
        }
        _ => {}
    }
}
