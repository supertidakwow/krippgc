#![deny(unsafe_op_in_unsafe_fn)]

pub mod api;
mod frb_generated;

#[cfg(test)]
#[path = "../../../../audit/zeroization.rs"]
mod probe;

#[test]
fn zeroization_bridge_inputs() {
    let password = vec![0xa5; 24];
    // SAFETY: create_identity keeps this initialized Vec intact until drop.
    unsafe { probe::watch(&password) };
    assert!(api::create_identity(password).is_ok());
    probe::check("Rust bridge, kata sandi saat berhasil", 0);

    let invalid_key = vec![0xa5; 37];
    // SAFETY: restore_recovery borrows the bytes for validation then drops them.
    unsafe { probe::watch(&invalid_key) };
    assert!(api::restore_recovery(vec![], invalid_key, vec![1; 24]).is_err());
    probe::check("Rust bridge, KPGK ditolak", 0);
}
