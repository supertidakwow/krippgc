# Audit E2EE media · Alice dan Bob

**Keputusan 16 Desember 2026 — klaim E2EE untuk aplikasi Duodle belum layak dirilis.** KripPGC berhasil menjaga pemisahan akses dan integritas pada enam file uji. Duodle masih menggunakan backend lokal yang menerima foto asli. Pengujian tidak menemukan bukti login antardevice atau jalur unggah terenkripsi ke server produksi.

| Sasaran | Bukti dan batas pengujian |
|---|---|
| [KripPGC 6d75c79](https://github.com/supertidakwow/krippgc/tree/6d75c79) | CLI release Linux. 22 tes Rust lulus dan Clippy tanpa peringatan. [Skrip integrasi](../audit/media.py) memakai proses CLI terpisah, media sintetis FFmpeg, dan folder Alice, Bob, server, offline serta perangkat baru. [Log, ukuran dan SHA-256](../audit/media-results.txt) |
| [Duodle d737c35](https://github.com/supertidakwow/duodle/tree/d737c35) | Salinan bersih origin/master. [Dua pengujian Flutter](../audit/duodle_probe_test.dart) mendokumentasikan perilaku mock, termasuk kegagalan yang diharapkan. [Log](../audit/duodle-results.txt) |
| Di luar cakupan | HP fisik, penyimpanan OS, server aktif, lalu lintas jaringan, backup OS, notifikasi, log produksi dan audit kriptografi independen. Folder simulasi berada di satu mesin dengan izin OS yang sama. Tidak ada pengujian isolasi proses atau kontrol akses cloud. |

## 1 · Alice dan Bob login

**Hasil aplikasi** — kedua akun sintetis dapat didaftarkan, login dan dipasangkan dalam satu proses Flutter. [SessionController](https://github.com/supertidakwow/duodle/blob/d737c35/lib/core/session/session_controller.dart#L110-L121) memanggil [MockBackend](https://github.com/supertidakwow/duodle/blob/d737c35/lib/core/data/mock_backend.dart#L12-L82). Singleton tersebut menyimpan profil dan kata sandi dalam bentuk asli di memori. Tidak ada bukti akun tersebut disimpan di server. Jangan pakai kredensial asli pada mock.

**Inventaris simulasi KripPGC** — login akun dan identitas enkripsi merupakan dua hal terpisah. Tes membuat identitas lokal dan mencocokkan SHA-256 kunci publik dengan nilai yang dicatat langsung dari setiap penerima. KripPGC tidak mengeluarkan token login.

| Lokasi | Setelah pembuatan identitas | Setelah pengujian berbagi dan pencadangan |
|---|---|---|
| HP Alice | Kunci publik Alice, identitas pribadi terenkripsi dengan kata sandi, fingerprint | File asli dan hasil yang dibuka lokal. Kunci pemulihan disimpan terpisah. Folder HP lama dihapus saat simulasi pindah HP |
| HP Bob | Kunci publik Bob, identitas pribadi terenkripsi dengan kata sandi, fingerprint | Foto Bob dan hasil dekripsi media yang diizinkan |
| Server simulasi | Dua kunci publik KPGP | Total 17 objek berupa 2 KPGP, 6 KPGF, 8 KPGE dan 1 cadangan KPGR Alice yang dilindungi kunci offline |
| Media offline Alice | Belum diperlukan | Kunci pemulihan KPGK 37 byte tanpa enkripsi. Jangan tempatkan bersama cadangan |

Skrip hanya menyalin objek yang dipilih ke folder server. Ia tidak mengirim kata sandi, seed, DEK, kunci pemulihan atau media asli. Nama file, ukuran, fingerprint penerima dan jumlah envelope terlihat. Produksi perlu ID objek acak serta metadata dan thumbnail terenkripsi. Simpan kredensial sesi dan kunci pembuka lokal dengan perlindungan OS. Pisahkan rahasia enkripsi dari kredensial akun yang diketahui layanan autentikasi.

## 2 · Masing-masing membuat satu foto pribadi dan satu foto bersama

| JPEG sintetis | Asli → KPGF (byte) | Alice | Bob | Envelope |
|---|---:|---|---|---:|
| Pribadi Alice | 21.739 → 21.800 | Berhasil | Ditolak | 1 |
| Bersama dari Alice | 22.573 → 22.634 | Berhasil | Berhasil | 2 |
| Pribadi Bob | 20.525 → 20.586 | Ditolak | Berhasil | 1 |
| Bersama dari Bob | 23.014 → 23.075 | Berhasil | Berhasil | 2 |

Setiap hasil dekripsi yang diizinkan memiliki SHA-256 identik dengan input. Envelope pasangan yang dipakai oleh identitas yang salah ditolak. Akses foto pribadi dibatasi oleh kunci walaupun folder server dapat dibaca semua pihak dalam simulasi.

**Temuan prioritas tinggi pada Duodle** — uji Flutter memasukkan JPEG ke `addMemory` lalu membaca kembali byte yang identik dari `memoriesOf`. Jalur [pemilihan foto](https://github.com/supertidakwow/duodle/blob/d737c35/lib/features/memories/memories_screens.dart#L2760), [provider](https://github.com/supertidakwow/duodle/blob/d737c35/lib/features/memories/memories_provider.dart#L39-L54) dan [penyimpanan mock](https://github.com/supertidakwow/duodle/blob/d737c35/lib/core/data/mock_backend.dart#L468-L511) meneruskan byte foto. Ini membuktikan batas penyimpanan mock belum memakai KripPGC. Tidak ada bukti foto dikirim keluar perangkat.

## 3 · Alice mengirim video dan audio ke Bob

| Media | Asli → KPGF (byte) | Hasil |
|---|---:|---|
| MP4, 5 detik | 266.735 → 266.876 | Bob memulihkan salinan identik |
| WAV, 3 detik | 288.078 → 288.219 | Bob memulihkan salinan identik |

Kedua file melintasi beberapa frame. Hanya Bob mendapat envelope. Alice tetap memiliki file sumber tetapi identitasnya ditolak saat membuka envelope Bob. Pemotongan satu byte, perubahan bit terakhir dan pemasangan payload audio dengan envelope video gagal tanpa menerbitkan hasil dekripsi. Jalur kirim video dan audio antardua HP Duodle belum tervalidasi.

**Batas autentikasi** — proses ketiga memakai kunci publik Bob saja untuk membuat pasangan payload dan envelope yang baru. Perintah `verify` Bob menerima pasangan valid itu. Tidak ada tag yang dipalsukan. KripPGC v1 memeriksa integritas, tetapi tidak membuktikan asal Alice atau kebaruan pesan. Gunakan protokol pengiriman terautentikasi yang mengikat pengirim, penerima, identitas objek, versi dan isi. Tolak pemutaran ulang dan perubahan kunci yang belum diverifikasi.

## 4 · Alice mengganti HP

**Akun Duodle** — dalam proses Flutter baru, login menggunakan kredensial uji yang sebelumnya terdaftar gagal sesuai perilaku mock. Belum ada pemulihan akun lintas perangkat yang dapat diuji.

**Identitas KripPGC** — sebelum perangkat lama dihapus, Alice membuat kunci offline dan mengekspor cadangan. Setelah folder perangkat lama dihapus, kunci salah ditolak tanpa menghasilkan identitas. Pasangan yang benar dan kata sandi baru memulihkan fingerprint Alice. Foto pribadi Alice serta kedua foto bersama berhasil dipulihkan. Foto pribadi Bob dan video khusus Bob tetap ditolak.

~~~mermaid
flowchart TD
    A[HP lama Alice] -->|Ekspor sebelum kehilangan HP| B[Cadangan KPGR terenkripsi]
    B --> S[Server simulasi]
    K[KPGK offline milik Alice] --> I[Impor di HP baru]
    S -->|Ambil cadangan| I
    I --> F{Fingerprint sesuai catatan lama?}
    F -->|Ya| D[Buka envelope Alice dan verifikasi file]
    F -->|Tidak| X[Hentikan pemulihan]
    S -->|KPGF dan KPGE Alice| D
~~~

Login akun hanya boleh memberi akses ke objek terenkripsi. Pemulihan perlu cadangan yang sudah dibuat dan kunci offline yang cocok, atau transfer dari perangkat tepercaya. Reset kata sandi akun saja tidak boleh membuka media. Pemulihan identitas yang sama tidak mencabut akses HP lama.

## Syarat sebelum menyatakan E2EE di produksi

1. **Prioritas tinggi** — hubungkan klien dengan KripPGC sebelum unggah. Uji dua perangkat dengan server staging. Periksa permintaan, database, penyimpanan objek, pratinjau, log dan backup untuk memastikan tidak ada plaintext atau kunci pembuka.
2. **Prioritas tinggi** — ikat kunci publik ke pengguna dan perangkat dengan verifikasi independen. Uji penolakan penggantian kunci, substitusi pasangan file lengkap, replay dan pengirim yang tidak sah.
3. **Prioritas tinggi** — implementasikan autentikasi akun persisten dan pemulihan perangkat. Uji pencabutan sesi HP lama, pemulihan tanpa kunci dan rotasi identitas setelah kehilangan perangkat. Pastikan server tidak dapat memulihkan identitas sendirian.
4. **Privasi perangkat** — uji file sementara, cache galeri, backup otomatis, metadata lokasi, nama berkas, serta pembersihan setelah logout atau crash. Tinjau [model ancaman](threat-model.md) dan [batas pemulihan](recovery.md).

## Reproduksi

Di root KripPGC pada Linux dengan Rust, FFmpeg, Python 3 dan pexpect, gunakan perintah berikut. Skrip menghapus folder ujinya sendiri. Ukuran hasil encoding dapat berbeda antarversi FFmpeg. Log menggunakan FFmpeg 7.1.5. Kolom log media berurutan berupa nama, byte asli, byte KPGF, jumlah envelope dan SHA-256 asli.

~~~sh
cargo test --release --locked
cargo clippy --release --locked --all-targets -- -D warnings
cargo build --release --locked
python3 audit/media.py
~~~

Untuk probe aplikasi, jalankan dari root KripPGC dengan Flutter dan checkout Duodle di direktori saudara. Salinan sementara menghindari perubahan di proyek aplikasi.

~~~sh
work=$(mktemp -d)
git -C ../duodle archive d737c35 lib assets pubspec.yaml pubspec.lock test | tar -x -C "$work"
cp audit/duodle_probe_test.dart "$work/test/"
cd "$work"
flutter pub get
ffmpeg -loglevel error -f lavfi -i testsrc2=s=320x240 -frames:v 1 -threads 1 audit.jpg
flutter test --no-pub -r expanded test/duodle_probe_test.dart
flutter test --no-pub -r expanded --dart-define=FRESH_DEVICE=true test/duodle_probe_test.dart
~~~

Kedua probe yang lulus mencatat keterbatasan mock. Setelah integrasi, ubah ekspektasi menjadi penyimpanan terenkripsi dan login persisten.

Lihat juga [validasi KAT, tampering, fuzzing, performa dan security review](validation.md).
