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
    println!(
        "KPGF encryption: {:.1} MiB/s",
        mib as f64 / start.elapsed().as_secs_f64()
    );
}
