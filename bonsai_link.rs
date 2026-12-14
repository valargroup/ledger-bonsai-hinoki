//! BLAKE3 domains shared by the device and the host for synthetic benchmarks.
pub const CONTEXT: &[u8; 6] = b"ZcashT";
pub const PUBLIC: &str = "Hinoki Bench Bonsai key v1";
pub const PRIVATE: &str = "Hinoki Bench Bonsai link v1";

pub fn output(pk: &[u8; 40], tx: &[u8; 32], blind: Option<&[u8; 32]>) -> [u8; 32] {
    if let Some(blind) = blind {
        let mut h = blake3::Hasher::new_derive_key(PRIVATE);
        h.update(blind).update(pk).update(tx);
        *h.finalize().as_bytes()
    } else {
        blake3::derive_key(PUBLIC, pk)
    }
}
