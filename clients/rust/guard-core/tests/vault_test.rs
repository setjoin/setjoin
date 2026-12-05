use guard_core::vault::kdf::derive_subkey;

#[test]
fn test_derive_subkey_returns_32_bytes_and_is_deterministic() {
    let root = [0x42u8; 32];
    let k1 = derive_subkey(&root, b"setjoin-offline-db-v1");
    let k2 = derive_subkey(&root, b"setjoin-offline-db-v1");
    assert_eq!(k1.len(), 32);
    assert_eq!(k1, k2);
}

#[test]
fn test_derive_subkey_differs_by_domain_and_root() {
    let root_a = [0x11u8; 32];
    let root_b = [0x22u8; 32];
    assert_ne!(
        derive_subkey(&root_a, b"setjoin-offline-db-v1"),
        derive_subkey(&root_a, b"setjoin-offline-blob-v1")
    );
    assert_ne!(
        derive_subkey(&root_a, b"setjoin-offline-db-v1"),
        derive_subkey(&root_b, b"setjoin-offline-db-v1")
    );
}
