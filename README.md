# KripPGC

KripPGC mengenkripsi file di perangkat. Kamu bisa memakai terminal, Rust, atau Flutter. Versi ini belum diaudit secara independen.

## Coba tanpa file pribadi

Jalankan dari folder `krippgc` dengan Rust stable dan Cargo.

```sh
cargo run --release --example roundtrip
```

Demo membuat identitas sementara, mengenkripsi data contoh, lalu memeriksa hasilnya. Jika berhasil, log mencapai langkah **[10/10]**. Demo tidak membuat identitas permanen.

| Tujuan | Cara menjalankan |
|---|---|
| Buka menu interaktif | `cargo run --release` |
| Lihat semua perintah dan ekstensi | `cargo run --release -- --help` |
| Lihat parameter enkripsi | `cargo run --release -- encrypt --help` |
| Enkripsi file sendiri | [Contoh PowerShell](#enkripsi-file-dari-powershell) |

**Yang dikirim** hanya file terenkripsi `.kpgf` dan `.kpge` milik penerima. Simpan identitas `.kpgr` secara pribadi. Pisahkan kunci pemulihan `.kpgk` dari cadangan.

[Flutter Rust Bridge · panduan pemula dan kontrak API](docs/flutter-ffi.md)

## Mulai dari terminal

Buka PowerShell di folder proyek dengan Rust dan Cargo terpasang. Jalankan satu kali untuk membuka menu.

```powershell
cargo run --release
```

Untuk mencoba sendiri, gunakan salinan file kecil di folder pribadi. Lokasi relatif dihitung dari folder kerja yang tampil di menu. Tempel lokasi lengkap jika file berada di folder lain. Tekan Enter untuk menerima saran atau ketik `/batal` saat memilih lokasi.

1. **Buat identitas** sekali. Simpan `publik.kpgp`, `pribadi.kpgr` dan catat fingerprint. Karakter kata sandi disembunyikan. Lindungi identitas pribadi dan simpan kata sandi secara terpisah.
2. **Enkripsi file** dengan kunci publik tadi. Pilih misalnya `laporan.pdf`, cocokkan fingerprint, lalu ketik `y`. Simpan `laporan.pdf.kpgf` dan `laporan.pdf.kpge` bersama. File asli tetap ada.
3. **Cek integritas** bila perlu. Pilih identitas pribadi dan kedua file dari langkah 2. Masukkan kata sandi. Tidak ada file baru yang ditulis.
4. **Dekripsi file** dengan masukan yang sama untuk membuat `hasil-laporan.pdf`. Jika nama sudah dipakai, pilih nama baru. Tunggu pesan selesai sebelum membuka hasil.

Untuk berbagi, gunakan kunci publik penerima dan cocokkan fingerprint melalui kanal tepercaya. Kirim kedua file dari langkah 2 kepada penerima. Jangan kirim identitas pribadi atau kata sandi.

Ketik `0` untuk keluar. Di Windows, setelah build pertama kamu juga bisa menjalankan `.\target\release\krippgc.exe` dari PowerShell. Untuk otomatisasi, lihat [parameter CLI](#parameter). Perintah lama `cargo run --release --example file -- --help` tetap tersedia.

## Berbagi file dengan beberapa penerima

**Menu 6** mengenkripsi satu file sekali. Pilih file asli dan tujuan, masukkan satu lokasi kunci publik per baris, lalu tekan Enter pada baris kosong. Masukkan juga kunci publikmu jika ingin bisa membuka file atau menambahkan penerima nanti. Cocokkan setiap fingerprint melalui kanal tepercaya sebelum menyetujui.

Contoh PowerShell untuk Ana dan Budi (perintah langsung menganggap fingerprint sudah diverifikasi).

```powershell
cargo run --release -- multi --input laporan.pdf --payload laporan.kpgf --recipient ana.kpgp --recipient budi.kpgp
```

| Penerima | File bersama | Envelope sesuai urutan |
|---|---|---|
| Ana | `laporan.kpgf` | `laporan.kpgf.1.kpge` |
| Budi | `laporan.kpgf` | `laporan.kpgf.2.kpge` |

Kirim setiap orang kedua file pada barisnya. Untuk menu 3 atau 4, pilih identitas pribadi sendiri, file bersama dan masukkan nama envelope bernomor yang sesuai. Nomor hanya membantu memilih file. KripPGC memeriksa kunci dan autentikasi saat membukanya.

**Menu 7** memungkinkan Ana memberi Cici akses setelah enkripsi. Ana memasukkan kata sandinya sendiri. Program memeriksa seluruh payload dan membuat satu envelope baru tanpa menulis ulang payload.

```powershell
cargo run --release -- rewrap --identity ana.kpgr --payload laporan.kpgf --envelope laporan.kpgf.1.kpge --public-key cici.kpgp --new-envelope cici.kpge
```

Kirim Cici `laporan.kpgf` dan `cici.kpge`. Akses Ana dan Budi tetap berlaku. Setiap penerima yang dapat membuka file juga dapat membagikan ulang akses. Bagikan hasil hanya setelah seluruh proses sukses.

## Pemulihan identitas

Siapkan pemulihan selagi kata sandi masih tersedia. Gunakan **8** untuk membuat kunci rahasia `.kpgk`, lalu **9** untuk mengekspor cadangan terenkripsi `.kpgr`. Simpan keduanya di tempat terpisah. Pilih **10** untuk memulihkan identitas dengan kata sandi baru. Pilih **11** untuk mengganti pasangan kunci pemulihan dan cadangan. Pasangan lama tetap berlaku.

[Panduan pemulihan, rotasi dan contoh PowerShell](docs/recovery.md)

## Arti ekstensi file

Pilih **5** di menu atau jalankan `cargo run --release -- --help` untuk melihat panduan ini di terminal.

| Contoh file | Fungsi | Siapa yang menyimpannya? |
|---|---|---|
| `publik.kpgp` | Kunci publik untuk mengenkripsi file bagi penerima | Penerima membagikannya kepada pengirim |
| `pemulihan.kpgk` | Kunci pemulihan tanpa enkripsi | Simpan offline dan terpisah dari cadangan |
| `cadangan.kpgr` | Cadangan terenkripsi yang dibuka dengan .kpgk | Hanya pemilik identitas |
| `pribadi.kpgr` | Identitas pribadi yang dilindungi kata sandi | Hanya pemilik identitas. Simpan salinan cadangan di tempat aman |
| `laporan.pdf.kpgf` | Isi PDF yang telah dienkripsi | Pengirim mengirimkannya bersama file .kpge |
| `laporan.pdf.kpge` | Kunci untuk membuka isi file, dibungkus khusus untuk penerima | Penerima menyimpannya bersama file .kpgf yang sesuai |

Untuk memeriksa atau mendekripsi file, gunakan pasangan `.kpgf` dan `.kpge` dari enkripsi yang sama, identitas `.kpgr` penerima dan kata sandinya. Membuat identitas baru tidak memulihkan akses ke file lama.

Pada `laporan.pdf.kpgf`, bagian `.pdf` membantu mengingat format asli. Nama file tetap terlihat. Mengganti ekstensi tidak mengubah isi file. Gunakan menu 4 untuk menghasilkan PDF yang bisa dibuka.

## Menggunakan library Rust

```rust
use krippgc::*;
let alice = try_generate_identity()?;
let bob = try_generate_identity()?;
let public = get_public_key(&alice);
let fingerprint = get_key_fingerprint(&public);
let recipient = PublicKey::from_bytes(&public.to_bytes())?;
assert_eq!(fingerprint, get_key_fingerprint(&recipient));

let dek = try_generate_file_key()?;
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

Contoh ini memakai satu identitas untuk mengirim dan membuka file sendiri. Jalankan dari folder proyek di komputer tepercaya. Ganti `laporan.pdf` dengan lokasi file yang ada. Untuk data pribadi, gunakan lokasi di luar repo untuk identitas, cadangan, dan hasil dekripsi.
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
cargo run --release -- encrypt --help
cargo run --release -- keygen --public-key publik.kpgp --identity pribadi.kpgr
cargo run --release -- encrypt --public-key publik.kpgp --input laporan.pdf --payload laporan.kpgf --envelope laporan.kpge
cargo run --release -- verify --identity pribadi.kpgr --payload laporan.kpgf --envelope laporan.kpge
cargo run --release -- decrypt --identity pribadi.kpgr --payload laporan.kpgf --envelope laporan.kpge --output hasil.pdf
```

Pengirim mengirim pasangan `laporan.kpgf` dan `laporan.kpge`. Penerima dapat langsung menjalankan `decrypt` atau memilih `verify` untuk memeriksa integritas saja.

- Bagikan hanya kunci publik KPGP. Konfirmasi fingerprint penerima melalui kanal tepercaya sebelum enkripsi. Lindungi cadangan KPGR dan kata sandinya secara terpisah.
- Simpan payload KPGF dan envelope KPGE berpasangan. Enkripsi memakai DEK baru per file. Setiap keluaran disimpan terpisah tanpa menimpa file lama. CLI memeriksa tujuan melalui direktori induk kanonis. Untuk keygen, encrypt, multi dan rotate, jika publikasi gagal, CLI mencoba menghapus hasil yang baru dibuat oleh operasi itu. Gunakan direktori privat tanpa penulis lain. Ini bukan transaksi atomik lintas file. Periksa sisa file jika muncul peringatan pembersihan atau proses berhenti mendadak.
- `verify` memeriksa semua frame hingga penanda akhir tanpa menyimpan plaintext. Pemeriksaan ini tidak membuktikan identitas pengirim.
- `decrypt` juga memeriksa integritas. File hasil muncul setelah verifikasi berhasil. Jika proses terhenti mendadak, file sementara berisi plaintext bisa tertinggal. Pertahankan file asli sampai hasil pemulihan diperiksa.

## Laporan dan panduan teknis

[Audit E2EE media dan empat skenario Alice–Bob](docs/e2ee-audit.md)

[Bukti penghapusan memori dan cara menguji sendiri](docs/zeroization.md)

[Panduan teknis, diagram alur dan empat skenario Alice–Bob](docs/technical-overview.md)
