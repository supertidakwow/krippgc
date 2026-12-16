# Keputusan pemilihan penyedia kriptografi

**Keputusan v1** menggunakan libcrux untuk X-Wing, RustCrypto untuk primitif simetris, x25519-dalek untuk pemeriksaan tambahan kunci publik, serta sumber acak OS. Versi berikut berasal dari [Cargo.lock](../Cargo.lock) pada build acuan. Aplikasi pengguna crate perlu mengunci dependensinya sendiri.

| Fungsi | Implementasi | Alasan dan konsekuensi |
|---|---|---|
| KEM hybrid | libcrux-kem 0.0.12, libcrux-ml-kem 0.0.13, libcrux-traits 0.0.11, x25519-dalek 3.0.0 | Satu konstruksi X-Wing draft 06 dengan combiner dan encoding terdefinisi. Seed 32 byte. Validasi modulus ML-KEM dan tolak titik X25519 berorde rendah saat impor serta saat memeriksa komponen X25519 ciphertext. |
| Pembungkus dan stream | chacha20poly1305 0.10.1, XChaCha20-Poly1305 | Nonce 24 byte memberi ruang untuk prefix acak dan indeks. Tag terpisah 16 byte cocok untuk frame terbatas. Interoperabilitas memerlukan varian XChaCha. |
| Derivasi KEK | hkdf 0.12.4 dengan SHA-256 | Memisahkan konteks envelope dan mengikat header lengkap ke kunci. |
| Fingerprint | sha2 0.10.9 | Digest 32 byte yang mudah dibandingkan lintas implementasi. |
| Recovery | argon2 0.5.3, Argon2id v19 | Biaya memori membatasi tebakan paralel. Profil tetap 64 MiB, tiga iterasi, satu lane perlu diukur di perangkat sasaran. |
| Keacakan dan memori | getrandom 0.4, zeroize | Tidak ada seed buatan pengguna untuk enkripsi. Operasi fallible mengembalikan Error::Entropy saat RNG gagal. Fungsi generate lama tetap panic jika OS gagal menyediakan entropi. |

## Alternatif yang dipertimbangkan

- Merangkai ML-KEM dan X25519 sendiri menambah keputusan tentang combiner, urutan byte dan validasi. X-Wing sudah menentukan ketiganya.
- OpenSSL melalui FFI cocok bila organisasi mengelola provider native. Dukungan X-Wing draft yang sama dan XChaCha perlu diverifikasi per distribusi. Build ini menghindari dependensi tersebut.
- AES-GCM dapat memanfaatkan akselerasi perangkat tertentu. Nonce dan format frame perlu dirancang ulang untuk suite tersebut. Tidak ada hasil benchmark yang mendasari klaim performa di sini.

## Kebijakan perubahan

V1 menetapkan satu suite tanpa negosiasi atau fallback klasik. Perubahan combiner, encoding, algoritma atau parameter KDF yang mengubah byte memerlukan versi baru. Pertahankan pembaca lama selama migrasi. Uji vektor lintas versi, input rusak, pemulihan arsip dan interoperabilitas sebelum memperbarui provider. Tinjau advisori keamanan dan fitur transitif saat memperbarui lockfile.

Rujukan teknis mencakup [X-Wing draft 06](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-06), [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203), [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) dan [XChaCha](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03). X-Wing dan XChaCha di sini mengikuti draft. Penggunaan ML-KEM tidak menyatakan sertifikasi FIPS untuk library.

## Kebijakan kompatibilitas arsip v1

KPGF dan KPGE v1 tetap terikat pada konstruksi draft yang dijelaskan di atas. Jangan menganggap implementasi RFC mendatang dapat membuka arsip ini. Pertahankan x-wing 0.1.1 dan varian RejectNonContrib selama pengujian migrasi. Sebelum mengganti provider, jalankan tes v1_known_answer terhadap fixture yang sudah disimpan di tests/vectors tanpa membuat ulang nilai harapannya. Fixture lokal ini menguji kompatibilitas arsip, bukan sertifikasi standar atau vektor resmi NIST.

Bila encoding atau algoritma final berbeda, gunakan versi record baru dan dispatch eksplisit berdasarkan magic serta versi. Migrasi perubahan KEM saja dapat membuka DEK lama dan membungkus ulang untuk identitas baru jika format payload tetap didukung. Perubahan AEAD payload memerlukan dekripsi terverifikasi dan enkripsi ulang dengan DEK baru. Verifikasi salinan baru sebelum menghentikan dukungan pembaca lama.

## Jejak versi dan migrasi v1

Pemeriksaan 16 Desember 2026 menggunakan indeks crates.io, changelog paket yang diunduh dan [RustSec 6ec1da0](https://github.com/RustSec/advisory-db/tree/6ec1da0). Ketiga paket libcrux langsung dikunci ke versi tepat. Gunakan Rust 1.88 atau lebih baru untuk libcrux dan jalankan Cargo dengan `--locked`.

| Paket | Riwayat rilis yang diperiksa | Keputusan |
|---|---|---|
| [libcrux-kem](https://crates.io/crates/libcrux-kem/versions) | 0.0.2 (25 Mar 2025), 0.0.9 (15 Jul 2026), 0.0.10 (7 Okt), 0.0.11 (19 Nov), 0.0.12 (9 Des) | 0.0.12 menyediakan XWing lewat trait arrayref. Perbaikan panic saat decoding kunci dan input seed pendek masuk 0.0.10 ([0330](https://rustsec.org/advisories/RUSTSEC-2026-0330.html), [0331](https://rustsec.org/advisories/RUSTSEC-2026-0331.html)). |
| [libcrux-ml-kem](https://crates.io/crates/libcrux-ml-kem/versions) | 0.0.11 (7 Okt 2026), 0.0.12 (19 Nov), 0.0.13 (9 Des) | 0.0.13 menambah penghapusan kunci privat dan sejumlah nilai sementara serta memperbaiki API incremental. KripPGC memakai API biasa. |
| [x-wing](https://crates.io/crates/x-wing/versions) | 0.1.0 (9 Jul 2026), 0.1.1 (1 Okt) | 0.1.1 dengan ml-kem 0.3.8 hanya untuk tes silang RustCrypto. |

Versi transitif pada lockfile utama telah melewati batas perbaikan RustSec untuk libcrux-ecdh 0.0.11 (0023), intrinsics 0.0.11 (0133 tahun 2025), secrets 0.0.9 (0212) dan sha3 0.0.13 (0074, 0207, 0208). Lockfile juga memuat proc-macro-error2 2.0.1 yang [tidak dipelihara](https://rustsec.org/advisories/RUSTSEC-2026-0173.html). Paket itu tidak muncul pada pohon aktif Linux yang diuji. Periksa lagi untuk tiap target.

Migrasi mempertahankan combiner draft 06 dari provider dan menambah dependensi transitif. Identitas menyimpan seed 32 byte serta kunci ekspansi 2432 byte dalam Zeroizing. Hanya seed yang masuk cadangan terenkripsi. Penghapusan seluruh buffer internal provider, audit independen dan verifikasi formal menyeluruh atas jalur X-Wing belum dikonfirmasi.

Ulangi pemeriksaan dengan `cargo tree --locked -e normal` dan `cargo test --locked --release`. Tes silang membandingkan kunci publik dari seed identik dan membuka ciphertext kedua arah. Jangan memperbarui fixture lama ketika mengganti provider.
