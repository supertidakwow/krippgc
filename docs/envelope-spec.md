# Spesifikasi envelope KPGE v1

Satu KPGE membungkus satu DEK 32 byte untuk satu penerima. Untuk banyak penerima, buat KPGE independen per public key dan simpan satu [payload KPGF](payload-spec.md). Tidak ada daftar penerima di dalam record. Semua offset di bawah berbasis nol, batas akhir eksklusif, tanpa padding. Magic berupa empat byte ASCII dan versi satu byte 0x01. Tolak panjang yang tidak persis, tipe salah atau versi asing.

## Kunci publik KPGP

Record 1221 byte terdiri dari KPGP pada 0..4, versi pada 4..5, kunci enkapsulasi ML-KEM-768 pada 5..1189 dan kunci publik X25519 pada 1189..1221. Gunakan encoding X-Wing draft 06. Validasi bagian ML-KEM melalui provider dan tolak titik X25519 nonkontributif. Fingerprint adalah SHA-256 atas seluruh 1221 byte termasuk magic dan versi. Simpan digest mentah 32 byte dalam KPGE. Representasi hex hanya untuk tampilan.

## Tata letak KPGE

| Offset | Byte | Isi |
|---|---:|---|
| 0..4 | 4 | KPGE |
| 4..5 | 1 | 01 |
| 5..37 | 32 | Fingerprint penerima |
| 37..1125 | 1088 | Ciphertext ML-KEM-768 |
| 1125..1157 | 32 | Public key X25519 ephemeral |
| 1157..1181 | 24 | Nonce acak baru |
| 1181..1213 | 32 | DEK terenkripsi |
| 1213..1229 | 16 | Tag XChaCha20-Poly1305 |

Total **1229 byte**. Header H adalah byte 0..1181. Ciphertext X-Wing adalah byte 37..1157. Jangan menyusun sendiri shared secret dari dua komponen.

~~~text
(ct, ss) = XWing.Encapsulate(recipient)
H = ASCII("KPGE") || 01 || fingerprint || ct || nonce
PRK = HKDF-Extract-SHA256(ASCII("KripPGC/v1/envelope"), ss)
KEK = HKDF-Expand-SHA256(PRK, H, 32)
(C, T) = XChaCha20Poly1305.Seal(KEK, nonce, DEK, AAD=H)
record = H || C || T
~~~

Salt HKDF tepat seperti tertulis, tanpa terminator NUL. Enkapsulasi dan nonce harus baru setiap wrap. Untuk unwrap, periksa struktur dan fingerprint identitas lokal, lakukan decapsulation dengan penolakan kontribusi X25519 nol, turunkan KEK dari H asli dan verifikasi tag. Kembalikan DEK hanya setelah sukses. Fingerprint berbeda, kegagalan decapsulation atau tag salah menghasilkan Authentication. Record salah ukuran atau versi menghasilkan Format.

Rewrap membuka envelope sumber lalu membungkus DEK yang sama untuk penerima baru dengan randomness baru. Verifikasi hasil sebelum mengganti salinan lama. Payload tidak berubah. Envelope tidak memuat ID file, hash payload, tanda tangan atau nomor revisi. Kecocokan DEK teruji ketika payload diautentikasi. Lihat [model ancaman](threat-model.md) untuk substitusi pasangan record dan pencabutan akses.

## Cadangan identitas KPGR

KPGR berukuran **93 byte**. Isinya adalah magic KPGR pada 0..4, versi pada 4..5, salt acak 5..21, nonce acak 21..45, seed X-Wing terenkripsi 45..77 dan tag 77..93. Setiap ekspor memakai salt serta nonce baru.

Turunkan kunci 32 byte dengan Argon2id versi 0x13, memori 65536 KiB, tiga iterasi, paralelisme satu, tanpa secret atau associated data Argon2. Gunakan byte password persis tanpa normalisasi. Password kosong ditolak. Enkripsi seed 32 byte menggunakan XChaCha20-Poly1305 dengan AAD berupa header 0..45. Saat impor, periksa ukuran dan versi sebelum KDF, autentikasi sebelum rekonstruksi identitas, lalu cocokkan fingerprint dengan nilai tepercaya. Password salah dan tag rusak sama-sama menghasilkan Authentication.

## API beberapa penerima

`encrypt_for_recipients` membuat satu DEK baru dan menulis satu KPGF. Hasilnya berupa daftar KPGE v1 sesuai urutan kunci publik. `wrap_file_key_for_recipients` membungkus DEK yang sudah tersedia dengan randomness baru per penerima. Daftar kosong dan fingerprint duplikat menghasilkan `Error::Format` sebelum payload ditulis. Buang keluaran parsial jika penulisan gagal.

Gunakan `unwrap_file_key` dengan satu envelope yang sesuai. `rewrap_file_key` mengautentikasi envelope sumber tanpa membaca payload. CLI rewrap menambahkan pemeriksaan kecocokan dengan membuka DEK, memanggil `verify_file` sampai akhir payload, lalu menjalankan `wrap_file_key` untuk penerima baru.
