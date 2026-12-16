# Validasi KripPGC v1

Pengujian pada commit `4e43645` menggunakan Linux x86_64, AMD EPYC 9V74 dan Rust 1.100.1. Pemeriksaan ini melanjutkan [audit E2EE media](e2ee-audit.md).

## Known-answer dan tampering

- **Known-answer lulus.** `v1_known_answer` membuka KPGR, membandingkan KPGP byte demi byte, membuka KPGE, lalu memulihkan `firstsecond` dari KPGF. Fixture encoder historis `503db18` dipakai tanpa regenerasi. Ini mencakup regresi wire format v1. Vektor resmi NIST dan validasi FIPS berada di luar cakupan.
- **Interoperabilitas lulus.** `wire_v1` memeriksa keluaran baru dengan pembacaan offset terpisah. Tes silang membandingkan kunci publik dari seed identik dan decapsulation dua arah antara RustCrypto dan libcrux.
- **Tampering lulus.** Tes menolak kunci salah, header dan tag yang berubah, data terpotong atau berlebih, envelope dan cadangan yang rusak serta kontribusi X25519 nol. Tes dekripsi atomik memastikan kegagalan di akhir stream mempertahankan file tujuan lama dan membersihkan file sementara saat error normal.
- **Suite release dan Clippy lulus.** Sebanyak 22 tes berhasil, termasuk doctest.

Sumber tes tersedia di [stream_regression.rs](../tests/stream_regression.rs), [wire_v1.rs](../tests/wire_v1.rs), [recipients.rs](../tests/recipients.rs), [recovery.rs](../tests/recovery.rs) dan [hybrid.rs](../src/kem/hybrid.rs).

## Fuzz dan performa

- **Fuzz payload lulus.** LibFuzzer dengan AddressSanitizer menyelesaikan 100.000 iterasi dalam 35 detik tanpa crash atau laporan sanitizer. Seed awal sama dengan fixture KPGF valid dan target memakai DEK fixture. Hasil akhir `cov: 416`, `ft: 1159`, `corp: 29/2474b` dan `lim: 877`. Batas maksimum dikonfigurasi 131.200 byte, sedangkan batas panjang mutasi yang tercapai pada run ini 877 byte. Cakupan ini terbatas pada parser KPGF. KPGP, KPGE, KPGR dan KPGK belum difuzz secara terpisah.
- **Benchmark selesai.** Lima proses release mengenkripsi 16 MiB masing-masing ke sink. Hasilnya 970,7 / 1.060,2 / 1.062,5 / 1.194,5 / 973,0 MiB/s, dengan median **1.060,2 MiB/s**. Pengukuran ini mencakup streaming encryption di CPU cloud tanpa disk, KEM, dekripsi, atau recovery. Target performa produksi dan pengukuran perangkat belum tersedia.

## Security review

| Area | Kontrol yang diperiksa | Batas |
|---|---|---|
| Payload | Panjang dibatasi sebelum pembacaan. Tag setiap frame, penanda akhir dan EOF diperiksa | Pemakai API streaming harus membuang keluaran parsial saat gagal. Crash bisa menyisakan file sementara |
| Envelope | Fingerprint penerima diperiksa. Header terikat pada derivasi KEK dan AEAD | Aplikasi perlu autentikasi pengirim, pencegahan replay dan verifikasi kunci penerima melalui kanal tepercaya |
| Recovery | KPGR memakai Argon2id dan AEAD. KPGK berisi 32 byte acak OS | File KPGK rahasia tanpa enkripsi. Pasangan lama tetap berlaku setelah rotasi. Layanan impor perlu membatasi beban Argon2id |
| Dependensi | Nama dan versi kedua lockfile dicocokkan dengan RustSec snapshot `6ec1da0` (16 Desember 2026) | Lockfile fuzz mencatat `serde_json 1.0.150` dalam rentang [0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html), [0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html) dan [0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html). Paket muncul di pohon lintas target, tetapi absen di pohon Linux default. Lockfile utama memakai 1.0.157. Kedua lockfile mencatat `proc-macro-error2 2.0.1` yang [tidak dipelihara](https://rustsec.org/advisories/RUSTSEC-2026-0173.html) |

Review mencakup source dan pencocokan advisory. Evaluasi side-channel, audit independen provider, pengujian ponsel, dan pengamatan server produksi masih terbuka. Status aplikasi Duodle tetap mengikuti laporan audit E2EE media.

## Reproduksi

~~~sh
cargo test --release --locked
cargo clippy --release --locked --all-targets -- -D warnings
corpus=$(mktemp -d)
cp fuzz/seeds/valid "$corpus/valid"
cargo +nightly fuzz run payload "$corpus" -- -runs=100000 -max_len=131200
cargo bench --locked --bench stream
~~~
