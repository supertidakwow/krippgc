# KripPGC

Library Rust mandiri untuk enkripsi berkas hybrid. Versi awal ini belum diaudit. Tidak memerlukan Flutter.

```rust
use krippgc::*;
let alice = generate_identity();
let bob = generate_identity();
let public = get_public_key(&alice);
let fingerprint = get_key_fingerprint(&public);
let recipient = PublicKey::from_bytes(&public.to_bytes())?;
assert_eq!(fingerprint, get_key_fingerprint(&recipient));

let dek = generate_file_key();
let envelope = wrap_file_key(&recipient, &dek)?;
let mut ciphertext = Vec::new();
encrypt_file(&b"dokumen"[..], &mut ciphertext, &dek)?;

let rotated = rewrap_file_key(&alice, &envelope, &get_public_key(&bob))?;
let recovered = unwrap_file_key(&bob, &rotated)?;
let mut plaintext = Vec::new();
decrypt_file(&ciphertext[..], &mut plaintext, &recovered)?;
assert_eq!(plaintext, b"dokumen");
# Ok::<(), krippgc::Error>(())
```

Gunakan DEK baru per file. Simpan envelope bersama ciphertext sebagai dua objek terpisah. Bandingkan fingerprint SHA-256 lewat kanal tepercaya sebelum membungkus kunci. X-Wing draft 06 dari libcrux-kem menggabungkan ML-KEM-768 dan X25519. Format ini tidak menyediakan tanda tangan pengirim. Rewrap tidak mencabut akses pemegang DEK atau envelope lama.

Untuk file besar, teruskan File atau BufReader dan BufWriter. Dekripsi menulis setiap blok setelah tag blok lolos. Tulis ke file sementara privat, hapus bila gagal, dan publikasikan hanya setelah hasil Ok agar potongan awal file yang terpotong tidak dianggap lengkap.

Simpan hasil export_encrypted_identity(&identity, password) sebagai cadangan. Gunakan import_encrypted_identity(&bytes, password) untuk memulihkan identitas. Password berupa byte persis tanpa normalisasi. Gunakan frasa sandi kuat dan hapus buffer sandi milik pemanggil sesudah dipakai.

## Format biner v1

Semua record diawali empat byte ASCII dan satu byte versi 0x01. Angka multibyte memakai big endian. Ukuran di bawah dalam byte. Semua AEAD memakai XChaCha20-Poly1305 dengan tag 16 byte.

| Magic | Isi setelah versi |
|---|---|
| KPGP | public key X-Wing 1216 |
| KPGE | SHA-256 seluruh KPGP 32, ciphertext KEM 1120, nonce acak 24, DEK terenkripsi 32, tag |
| KPGR | salt acak 16, nonce acak 24, seed identitas terenkripsi 32, tag |
| KPGF | prefix nonce acak 16, lalu frame berulang berisi panjang u32, ciphertext sepanjang nilai tersebut, tag |

KPGE memakai HKDF-SHA256 dengan IKM shared secret X-Wing, salt ASCII KripPGC/v1/envelope dan info seluruh header sampai nonce. KPGR memakai Argon2id v19, 65536 KiB, tiga iterasi, satu lane, output 32 byte. Kedua record memakai header lengkap sampai nonce sebagai AAD.

KPGF memakai DEK 32 byte. Nonce tiap frame terdiri dari prefix dan indeks u64 mulai dari nol. AAD berisi magic, versi, dan panjang frame. Maksimum 65536 byte per frame. Frame nol terautentikasi wajib terakhir dan langsung diikuti EOF. File kosong tetap memiliki frame akhir.

## Verifikasi

Jalankan `cargo test --release --locked` dan `cargo clippy --all-targets --locked -- -D warnings` di direktori ini.

## Dokumentasi keamanan dan format v1

- [Model ancaman dan batas kepercayaan](docs/threat-model.md)
- [Pemilihan penyedia kriptografi](docs/crypto-provider.md)
- [Spesifikasi payload KPGF](docs/payload-spec.md)
- [Spesifikasi envelope KPGE, public key KPGP dan recovery KPGR](docs/envelope-spec.md)

## Struktur dan pengembangan

API tingkat crate tetap tersedia. Modul publik mencakup `identity`, `envelope`, `stream`, `recovery` dan `error`. Modul internal `kem` menangani X-Wing dan derivasi KEK. Modul internal `format` menyatukan header v1 serta encoding dan decoding record kunci.

- `cargo run --release --example roundtrip` menampilkan 10 tahap dari pembuatan identitas hingga uji perubahan satu bit, termasuk rewrap untuk penerima baru, dekripsi atomik ke file sementara, pemulihan identitas, dan durasi total.
- `cargo bench --bench stream` mengukur throughput enkripsi 16 MiB tanpa I/O disk.
- `cargo run --example fuzz_stdin < input.bin` memeriksa satu input biner hingga 1 MiB. Harness ini menguji penolakan awal parser dengan kunci acak. Gunakan tes integrasi untuk jalur dengan autentikasi valid.
- `cargo doc --no-deps` membangun dokumentasi API dari komentar Rustdoc.

## Fondasi kriptografi

Gunakan `try_generate_identity()?` dan `try_generate_file_key()?` untuk menangani kegagalan entropi OS melalui `Error::Entropy`. Dua fungsi lama tanpa awalan `try_` tetap tersedia dan dapat panic jika entropi gagal. Aplikasi yang melakukan match menyeluruh pada enum Error perlu menangani varian baru ini.

Setiap enkapsulasi X-Wing menggunakan 64 byte acak baru dari OS. Decapsulation menolak kontribusi X25519 nol. Pada ML-KEM, ciphertext yang berubah dapat menghasilkan rahasia pengganti. Keberhasilan verifikasi tag envelope wajib sebelum DEK dikembalikan. HKDF-SHA256 mengikat KEK pada header lengkap KPGE v1.

Guard Zeroizing membersihkan buffer seed, DEK, randomness KEM, shared secret, KEK, area kerja Argon2 dan buffer stream saat dilepas. Kunci privat hasil ekspansi ada dalam Zeroizing selama identitas hidup. Ini tidak menjamin penghapusan semua salinan sementara dari register, stack atau memori internal provider. Pemanggil bertanggung jawab atas buffer password dan plaintext miliknya.

## Regresi format dan fuzzing

Gunakan `decrypt_file_atomic(input, destination, &dek)?` untuk memublikasikan plaintext ke path hanya setelah seluruh stream lolos autentikasi. Lihat [perilaku file sementara](docs/payload-spec.md).

Tes `cargo test --release --locked v1_known_answer` membaca arsip tetap dari encoder 503db18. Identitas dan kunci dalam fixture bersifat publik dan khusus pengujian. Jangan memperbarui fixture lama saat mengganti provider.

Target cargo-fuzz memakai kunci tetap yang sesuai dengan seed KPGF valid. Jalankan dari root repository dengan Rust nightly dan cargo-fuzz terpasang.

~~~sh
mkdir -p fuzz/corpus/payload
cp fuzz/seeds/valid fuzz/corpus/payload/valid
cargo +nightly fuzz run payload -- -runs=10000 -max_len=131200
~~~

Corpus kerja terpisah dari fixture. Seed valid mencapai kedua frame data dan terminator. Mutasi dapat menguji kegagalan setelah frame pertama berhasil diautentikasi.

## Enkripsi file dari PowerShell

Jalankan dari root proyek di direktori tepercaya. Ganti `laporan.pdf` dengan file asli.
Jalankan keygen sekali dan simpan kata sandi kuat di pengelola kata sandi.

### Alur file

```mermaid
flowchart TD
    K["keygen + kata sandi"] --> P["publik.kpgp · bagikan ke pengirim"]
    K --> I["pribadi.kpgr · simpan sendiri"]
    P --> E["encrypt · buat DEK acak 256 bit"]
    F["laporan.pdf"] --> E
    E -->|XChaCha20-Poly1305| D["laporan.kpgf · isi terenkripsi"]
    E -->|X-Wing + HKDF untuk kunci pembungkus| W["laporan.kpge · DEK terbungkus"]
    I -->|kata sandi| U["Buka DEK"]
    W --> U
    U --> C{"Autentikasi semua frame dan akhir file"}
    D --> C
    C -->|verify berhasil| V["Status valid tanpa file hasil"]
    C -->|decrypt berhasil| O["hasil.pdf"]
    C -->|gagal| X["Berhenti tanpa menerbitkan hasil"]
```

### Parameter

| Parameter | Dibaca oleh | Ditulis oleh | Isi |
|---|---|---|---|
| `--public-key` | encrypt | keygen | Kunci publik penerima |
| `--identity` | verify, decrypt | keygen | Identitas pribadi terlindung kata sandi |
| `--input` | encrypt | — | File asli, format bebas |
| `--payload` | verify, decrypt | encrypt | Isi file terenkripsi |
| `--envelope` | verify, decrypt | encrypt | Kunci file terbungkus untuk penerima |
| `--output` | — | decrypt | File hasil pemulihan |

Semua parameter pada tiap contoh wajib untuk perintah tersebut. Urutan opsi bebas. Gunakan tanda kutip untuk lokasi dengan spasi. Sintaks lama tanpa nama opsi tetap didukung. Jangan mencampur kedua cara.

```powershell
cargo run --release --example file -- encrypt --help
cargo run --release --example file -- keygen --public-key publik.kpgp --identity pribadi.kpgr
cargo run --release --example file -- encrypt --public-key publik.kpgp --input laporan.pdf --payload laporan.kpgf --envelope laporan.kpge
cargo run --release --example file -- verify --identity pribadi.kpgr --payload laporan.kpgf --envelope laporan.kpge
cargo run --release --example file -- decrypt --identity pribadi.kpgr --payload laporan.kpgf --envelope laporan.kpge --output hasil.pdf
```

Pengirim mengirim pasangan `laporan.kpgf` dan `laporan.kpge`. Penerima dapat langsung menjalankan `decrypt` atau memilih `verify` untuk memeriksa integritas saja.

- Bagikan hanya kunci publik KPGP. Konfirmasi fingerprint penerima melalui kanal tepercaya sebelum enkripsi. Lindungi cadangan KPGR dan kata sandinya secara terpisah.
- Simpan payload KPGF dan envelope KPGE berpasangan. Enkripsi memakai DEK baru per file. Setiap keluaran disimpan terpisah tanpa menimpa file lama. Jika operasi kedua gagal, file pertama bisa sudah tersimpan.
- `verify` memeriksa semua frame hingga penanda akhir tanpa menyimpan plaintext. Pemeriksaan ini tidak membuktikan identitas pengirim.
- `decrypt` juga memeriksa integritas. File hasil muncul setelah verifikasi berhasil. Jika proses terhenti mendadak, file sementara berisi plaintext bisa tertinggal. Pertahankan file asli sampai hasil pemulihan diperiksa.
