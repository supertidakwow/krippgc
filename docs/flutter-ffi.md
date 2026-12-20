# KripPGC dari Flutter

## Panduan untuk pemula

Flutter Rust Bridge menghubungkan kode Dart di aplikasi dengan mesin enkripsi Rust di perangkat. Aplikasi bisa meminta Rust membuat identitas, mengunci file, memeriksa integritas, dan membukanya kembali. Aplikasi tetap mengatur akun, lokasi penyimpanan, pengiriman ke server, dan tampilan.

1. **Buat identitas** untuk Alice dan Bob. Simpan identitas terenkripsi secara pribadi. Bagikan kunci publik dan cocokkan fingerprint melalui kanal tepercaya.
2. **Enkripsi foto, video, atau audio** dari lokasi file lokal. Bila Alice memilih dirinya sendiri dan Bob, hasilnya satu file terenkripsi dan dua envelope. Envelope adalah kunci file yang dibungkus untuk penerima tertentu.
3. **Kirim file terenkripsi dan envelope yang sesuai.** Bob membuka keduanya dengan identitas miliknya. Aplikasi memilih lokasi baru untuk hasil dekripsi.
4. **Siapkan pemulihan** selagi kata sandi diketahui. Simpan cadangan terenkripsi dan kunci pemulihan di tempat berbeda. Pada HP baru, pasangan tersebut dapat memulihkan identitas yang sama dengan kata sandi baru.

~~~mermaid
flowchart LR
    A[File lokal Alice] --> B[Flutter memanggil API Rust]
    C[Kunci publik Bob yang sudah diperiksa] --> B
    B --> D[File KPGF dan envelope KPGE Bob]
    D --> E[Penyimpanan atau transfer]
    E --> F[Flutter Bob memanggil API Rust]
    G[Identitas Bob dan kata sandi] --> F
    F --> H[File hasil di HP Bob]
~~~

## Menjalankan contoh

Buka folder krippgc. Siapkan Rust stable dan Dart 3.13 atau lebih baru. Jalankan tiga perintah ini di Windows atau Linux.

~~~sh
cd bindings/flutter
dart pub get
cargo build --release --locked --manifest-path rust/Cargo.toml
~~~

Di Linux jalankan perintah ini.

~~~sh
dart run bin/smoke.dart rust/target/release/libkrippgc_flutter.so
~~~

Di Windows gunakan PowerShell.

~~~powershell
dart run bin/smoke.dart rust/target/release/krippgc_flutter.dll
~~~

Jika muncul **Lulus**, uji identitas, enkripsi dan pemulihan berhasil. Demo membersihkan file sementara. Jalankan `dart run bin/smoke.dart --help` untuk melihat contoh perintah lagi.

## Memasang di proyek Flutter

Tambahkan paket Dart dengan dependensi path. Sesuaikan lokasi clone di mesin pengembangan.

~~~yaml
dependencies:
  krippgc_flutter:
    path: ../krippgc/bindings/flutter
~~~

Kemas **library native yang sesuai platform dan arsitektur** bersama aplikasi. Paket Dart tidak membangun atau mengemas library native secara otomatis. Di Android, contoh lokasi untuk arm64 adalah `android/app/src/main/jniLibs/arm64-v8a/libkrippgc_flutter.so`. Dengan Android NDK dan `cargo-ndk` terpasang, jalankan dari `bindings/flutter/rust`. Ganti path output dengan lokasi aplikasi yang sebenarnya.

~~~sh
rustup target add aarch64-linux-android
cargo ndk -t arm64-v8a -o /path/to/app/android/app/src/main/jniLibs build --release --locked
~~~

Tambahkan ABI lain bila mendistribusikan ke perangkat lain. Untuk desktop, bangun `.so`, `.dll`, atau `.dylib` untuk target dan sertakan di aplikasi. Gunakan lokasi absolut saat memuat file di desktop. iOS memerlukan integrasi linker dan packaging tersendiri. Konfigurasi bridge ini menonaktifkan Web.

Lakukan inisialisasi sekali sebelum memanggil API, misalnya pada startup Flutter setelah `WidgetsFlutterBinding.ensureInitialized()`.

~~~dart
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show ExternalLibrary;
import 'package:krippgc_flutter/krippgc_flutter.dart';

await KripPgcBridge.init(
  externalLibrary: ExternalLibrary.open('libkrippgc_flutter.so'),
);
~~~

Contoh berikut menerima path lokal, KPGP Bob dan fingerprint yang Alice sudah cocokkan dengan Bob. Aplikasi menyimpan `envelope` sebagai file biner terpisah sebelum menandai dokumen siap dikirim.

~~~dart
final actual = await fingerprint(publicKey: bobPublicKey);
final hex = actual.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
if (hex != verifiedBobFingerprint) {
  throw StateError('Fingerprint Bob berbeda');
}
final envelopes = await encrypt(
  inputPath: photoPath,
  payloadPath: encryptedPhotoPath,
  recipients: [bobPublicKey],
);
final envelope = envelopes.single;
~~~

Tambahkan KPGP Alice sendiri ke daftar penerima jika ia perlu membuka arsip yang sama. Lihat [smoke test](../bindings/flutter/bin/smoke.dart) untuk panggilan dekripsi dan pemulihan lengkap.

## Kontrak API

| Fungsi Dart | Masukan | Hasil |
|---|---|---|
| `createIdentity` | Byte kata sandi | KPGP, fingerprint 32 byte, KPGR |
| `fingerprint` | KPGP penerima | SHA-256 32 byte dari KPGP yang valid |
| `identityPublicKey` | KPGR dan kata sandi | KPGP milik identitas itu setelah autentikasi |
| `encrypt` | Path sumber, path KPGF baru, daftar KPGP yang sudah diperiksa | KPGF di disk dan satu KPGE per penerima dalam urutan input |
| `verify` | Path KPGF, KPGE, KPGR dan kata sandi penerima | Berhasil jika seluruh payload valid |
| `decrypt` | Masukan verifikasi ditambah path hasil baru | File asli di path hasil |
| `rewrap` | Masukan verifikasi ditambah KPGP baru yang sudah diperiksa | KPGE baru untuk payload lama. Akses lama tetap berlaku |
| `exportRecovery` | KPGR dan kata sandi | KPGK dan cadangan KPGR dengan kunci itu |
| `restoreRecovery` | Cadangan KPGR, KPGK, kata sandi baru | Identitas dengan fingerprint lama dan KPGR baru |
| `rotateRecovery` | Cadangan KPGR dan KPGK lama | Pasangan baru. Pasangan lama tetap berlaku |

- Semua panggilan operasi mengembalikan `Future`. Path berupa `String` untuk file lokal biasa. Salin sumber dari URI Android `content://` atau penyedia cloud ke file lokal terlebih dahulu. Folder tujuan harus sudah ada.
- Record dan kata sandi memakai byte, misalnya `Uint8List.fromList(utf8.encode(password))`. Gunakan encoding yang sama saat membuka identitas. Format v1 tetap interoperabel dengan CLI. Ukuran KPGP 1.221 byte, KPGE 1.229 byte, KPGR 93 byte dan KPGK 37 byte.
- `BridgeError` membedakan format, autentikasi, kata sandi kosong, entropi, derivasi kunci, tujuan ada, dan kegagalan I/O. Tangani pula error pemuatan atau runtime bridge secara terpisah. `verify` memeriksa integritas file. Verifikasi identitas pengirim memerlukan protokol aplikasi.
- `encrypt` dan `decrypt` menerbitkan hasil lengkap melalui file sementara dan menolak menimpa tujuan. Simpan envelope yang dikembalikan sebelum membagikan KPGF. KPGF bisa tertinggal jika aplikasi berhenti setelah publikasi sebelum menyimpan envelope. Gunakan direktori aplikasi yang privat untuk output dan bersihkan file sementara usang setelah crash.
- Kata sandi dan KPGK melewati memori Dart dan bridge. Jangan tulis ke log, telemetry atau penyimpanan umum. Buffer masukan yang diterima Rust dihapus setelah operasi, tetapi penghapusan seluruh salinan dalam Dart atau transport bridge tidak dijamin. Simpan identitas dan kredensial dengan penyimpanan yang dilindungi perangkat.
- Batasi jumlah operasi berat yang dijalankan bersamaan. Impor atau ekspor identitas menggunakan Argon2id dengan area kerja 64 MiB per derivasi. DEK, KEK dan private key mentah tetap berada dalam proses Rust.

## Memelihara binding

API berada di `bindings/flutter/rust/src/api.rs`. Versi runtime Rust, paket Dart dan generator disamakan ke 2.12.0. Hasil generasi disimpan di repo supaya integrator dapat memakai Cargo dan Dart tanpa menjalankan generator.

~~~sh
cargo install flutter_rust_bridge_codegen --version 2.12.0 --locked
cargo install cargo-expand --locked
cd bindings/flutter
dart pub get
flutter_rust_bridge_codegen generate --config-file flutter_rust_bridge.yaml
~~~

PR yang mengubah API perlu memperbarui hasil generasi Dart dan Rust bersama-sama. File native dan API Dart harus berasal dari build yang kompatibel. Baca juga [format record](envelope-spec.md), [panduan pemulihan](recovery.md) dan [audit E2EE media](e2ee-audit.md).
