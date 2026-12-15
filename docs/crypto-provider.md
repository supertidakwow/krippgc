# Keputusan pemilihan penyedia kriptografi

**Keputusan v1** menggunakan implementasi RustCrypto untuk X-Wing dan primitif simetris, x25519-dalek untuk pemeriksaan tambahan kunci publik, serta sumber acak OS. Versi berikut berasal dari [Cargo.lock](../Cargo.lock) pada build acuan. Aplikasi pengguna crate perlu mengunci dependensinya sendiri.

| Fungsi | Implementasi | Alasan dan konsekuensi |
|---|---|---|
| KEM hybrid | x-wing 0.1.1, ml-kem 0.3.8, x25519-dalek 3.0.0 | Satu konstruksi X-Wing draft 06 dengan combiner dan encoding terdefinisi. Seed 32 byte. Decapsulation memakai varian RejectNonContrib. |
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
