//! Magic includes the version byte. All integers on the wire are big endian.
pub(crate) const PK: &[u8] = b"KPGP\x01";
pub(crate) const ENV: &[u8] = b"KPGE\x01";
pub(crate) const REC: &[u8] = b"KPGR\x01";
pub(crate) const FILE: &[u8] = b"KPGF\x01";
pub(crate) const CHUNK: usize = 65536;
pub(crate) const ENVELOPE_HEADER: usize = 5 + 32 + 1120 + 24;

pub(crate) const RECOVERY_HEADER: usize = 5 + 16 + 24;
pub(crate) const SEALED_LEN: usize = 32 + 16;
// Frame indices include the final empty frame and must never wrap.
pub(crate) fn nonce(prefix: &[u8; 16], index: u64) -> [u8; 24] {
    let mut n = [0; 24];
    n[..16].copy_from_slice(prefix);
    n[16..].copy_from_slice(&index.to_be_bytes());
    n
}
// Authenticate the length even for the zero-length end marker.
pub(crate) fn aad(len: u32) -> [u8; 9] {
    let mut a = [0; 9];
    a[..5].copy_from_slice(FILE);
    a[5..].copy_from_slice(&len.to_be_bytes());
    a
}
