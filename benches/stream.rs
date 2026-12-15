//! Measure streaming encryption without disk I/O or KEM setup.
use krippgc::{encrypt_file, generate_file_key};
use std::{
    io::{self, Read},
    time::Instant,
};

fn main() {
    let mib = 16;
    let key = generate_file_key();
    let start = Instant::now();
    encrypt_file(io::repeat(0).take(mib * 1024 * 1024), io::sink(), &key).unwrap();
    let elapsed = start.elapsed();
    println!(
        "Enkripsi KPGF | {mib} MiB tanpa I/O disk | {:.2?} | {:.1} MiB/s",
        elapsed,
        mib as f64 / elapsed.as_secs_f64()
    );
}
