# KripPGC v1 · Arsitektur dan alur berbagi file

KripPGC adalah library Rust dengan antarmuka terminal untuk mengenkripsi file bagi satu atau beberapa penerima. Alice dapat mengenkripsi dokumen untuk Bob hanya dengan kunci publik Bob. Bob membuka dokumen menggunakan identitas pribadinya dan kata sandi yang ia simpan sendiri.

**Satu file terenkripsi dapat dipakai bersama. Setiap penerima mendapat envelope sendiri.** KripPGC membuat file lokal. Pengguna memilih sendiri cara mengirim file dan mengonfirmasi fingerprint.

## Dua jenis kunci

- **DEK (Data Encryption Key)** adalah kunci acak 256 bit untuk satu payload. Semua penerima yang sah memulihkan DEK yang sama.
- **KEK (Key Encryption Key)** membungkus DEK untuk satu penerima. KripPGC menurunkannya dari rahasia bersama X-Wing dan header envelope dengan HKDF-SHA256. Setiap pembungkusan menggunakan keacakan baru.

Kata sandi melindungi cadangan identitas pribadi. Mengganti kata sandi cadangan tidak mengganti DEK file. CLI tidak menyimpan DEK atau KEK mentah sebagai file.

## Komponen dan titik masuk

| Komponen | Lokasi | Tanggung jawab |
|---|---|---|
| Program terminal | [main.rs](../src/main.rs), [cli](../src/cli/mod.rs) | Memulai menu, membaca argumen, memeriksa lokasi dan menyimpan hasil tanpa menimpa tujuan |
| API library | [lib.rs](../src/lib.rs) | Mengekspor tipe dan fungsi untuk aplikasi Rust. Aplikasi dapat memanggilnya langsung |
| Identitas | [identity](../src/identity/) | Membuat identitas, memvalidasi kunci publik dan menghitung fingerprint SHA-256 |
| Keacakan | [random.rs](../src/random.rs) | Mengisi seed, kunci dan nonce dengan keacakan OS |
| KEM dan derivasi | [kem](../src/kem/) | X-Wing draft 06 melalui libcrux, X25519 dan ML-KEM-768, lalu HKDF-SHA256 untuk KEK |
| Envelope | [envelope](../src/envelope/) | Membungkus, membuka dan membungkus ulang DEK. Menjaga urutan envelope sesuai daftar penerima |
| Streaming | [stream](../src/stream/) | XChaCha20-Poly1305 per frame hingga 64 KiB, autentikasi penanda akhir dan pemeriksaan EOF |
| Format dan kesalahan | [format](../src/format/), [error.rs](../src/error.rs) | Memeriksa versi, panjang dan struktur record serta memisahkan kegagalan format, autentikasi dan I/O |
| Pemulihan | [recovery](../src/recovery/) | Melindungi seed identitas dengan Argon2id dan XChaCha20-Poly1305 |

Saat menjalankan `cargo run --release`, Rust memulai `main()` di `src/main.rs`. Fungsi `cli::start()` memanggil `run()`. Menu interaktif dan argumen langsung sama-sama menuju `execute()`, yang memanggil API library sesuai pilihan. Untuk banyak penerima, [sharing.rs](../src/cli/sharing.rs) mengatur nama file dan [multi.rs](../src/envelope/multi.rs) membungkus DEK lalu mengenkripsi stream sekali.

## Diagram aliran data

```mermaid
flowchart LR
    R[Keacakan OS] --> D[DEK baru]
    F[laporan.pdf] --> S[Enkripsi per frame]
    D --> S
    S --> P[laporan.kpgf]
    D --> A[Bungkus untuk Alice]
    D --> B[Bungkus untuk Bob]
    PA[alice.kpgp] --> A
    PB[bob.kpgp] --> B
    A --> EA[laporan.kpgf.1.kpge]
    B --> EB[laporan.kpgf.2.kpge]
    P --> U[Alice]
    P --> V[Bob]
    EA --> U
    EB --> V
```

Untuk N penerima, ukuran envelope total adalah **N × 1.229 byte** di luar satu payload. Penomoran mengikuti urutan masukan. Pemilihan identitas diperiksa dengan fingerprint dan autentikasi envelope. Nomor file hanya membantu pengguna memilih pasangan.

## Flowchart verifikasi, dekripsi dan pemberian akses

```mermaid
flowchart TD
    I["Identitas .kpgr dan kata sandi"] --> K{Identitas terbuka?}
    K -->|Tidak| X[Berhenti tanpa menerbitkan hasil baru]
    K -->|Ya| U[Buka envelope sumber]
    E["Envelope .kpge"] --> U
    U --> T{Fingerprint dan tag valid?}
    T -->|Tidak| X
    T -->|Ya| D[Pulihkan DEK]
    D --> A[Proses seluruh frame]
    P["Payload .kpgf"] --> A
    A --> C{Tag, frame akhir dan EOF valid?}
    C -->|Tidak| X
    C -->|Ya| M{Perintah CLI}
    M -->|verify| V[Tampilkan status]
    M -->|decrypt| O[Terbitkan file hasil dari file sementara]
    M -->|rewrap| W[Bungkus DEK untuk penerima baru]
    B["Kunci publik baru .kpgp"] --> W
    W --> N[Simpan envelope baru]
```

CLI menulis hasil dekripsi ke file sementara selama pemeriksaan. Jika proses berhenti mendadak, file sementara bisa tertinggal. Gunakan direktori tepercaya. API streaming `decrypt_file` dapat meneruskan frame valid sebelum kesalahan di akhir terdeteksi.

## Empat skenario Alice dan Bob

### Persiapan

Jalankan dari folder proyek di PowerShell. Gunakan salinan dokumen uji bernama `laporan.pdf`. Alice dan Bob masing-masing menjalankan perintah miliknya sekali di perangkat sendiri. Untuk simulasi lokal, keduanya bisa memakai satu folder uji dengan nama file berbeda.

```powershell
# Alice
cargo run --release -- keygen --public-key alice.kpgp --identity alice.kpgr
# Bob
cargo run --release -- keygen --public-key bob.kpgp --identity bob.kpgr
```

Bob mengirim `bob.kpgp` kepada Alice. Alice mencocokkan fingerprint lengkap dengan Bob melalui kanal tepercaya. Setiap orang menyimpan `.kpgr` dan kata sandinya secara pribadi. Perintah langsung mengasumsikan fingerprint telah diperiksa. Menu meminta konfirmasi.

### 1. Alice membungkus kunci file untuk Bob · menu 2

Alice ingin hanya Bob yang menerima akses melalui envelope. Perintah `encrypt` membuat DEK baru, memanggil `wrap_file_key` untuk Bob dan mengenkripsi isi dokumen.

```powershell
cargo run --release -- encrypt --public-key bob.kpgp --input laporan.pdf --payload kirim.kpgf --envelope bob.kpge
```

Alice mengirim **kirim.kpgf dan bob.kpge**. Alice tetap memiliki file asli. Identitas Alice tidak dapat membuka envelope Bob.

### 2. Bob membuka kunci dan memulihkan dokumen · menu 3 dan 4

Bob menerima kedua file dari skenario 1. Ia memakai `bob.kpgr` dan mengetik kata sandinya saat diminta. `unwrap_file_key` memulihkan DEK setelah autentikasi envelope.

```powershell
cargo run --release -- verify --identity bob.kpgr --payload kirim.kpgf --envelope bob.kpge
cargo run --release -- decrypt --identity bob.kpgr --payload kirim.kpgf --envelope bob.kpge --output bob-hasil.pdf
```

Verifikasi terpisah bersifat opsional. Dekripsi juga memeriksa integritas. Jika sukses, Bob dapat membuka **bob-hasil.pdf**. Jika gagal, periksa identitas dan pasangan file sebelum meminta salinan ulang.

### 3. Alice dan Bob membuka arsip yang sama · menu 6

Alice ingin tetap bisa membuka arsip setelah mengirimkannya. Ia memasukkan kuncinya sendiri sebagai penerima pertama dan kunci Bob sebagai penerima kedua.

```powershell
cargo run --release -- multi --input laporan.pdf --payload laporan.kpgf --recipient alice.kpgp --recipient bob.kpgp
```

| Pemilik | Identitas lokal | Payload bersama | Envelope yang digunakan |
|---|---|---|---|
| Alice | `alice.kpgr` | `laporan.kpgf` | `laporan.kpgf.1.kpge` |
| Bob | `bob.kpgr` | `laporan.kpgf` | `laporan.kpgf.2.kpge` |

Alice mengirim Bob hanya payload dan envelope kedua. Keduanya bisa mengikuti skenario 2 dengan nama file pada baris masing-masing. Daftar penerima kosong atau berulang ditolak. Tunggu seluruh proses selesai sebelum berbagi karena setiap keluaran disimpan terpisah.

### 4. Alice menambahkan Bob ke arsip pribadi · menu 7

Alice semula membuat arsip untuk dirinya. Jika arsip sudah tersedia, lewati perintah pertama. Ia kemudian memberi Bob akses tanpa mengenkripsi ulang dokumen.

```powershell
cargo run --release -- encrypt --public-key alice.kpgp --input laporan.pdf --payload arsip.kpgf --envelope alice.kpge
cargo run --release -- rewrap --identity alice.kpgr --payload arsip.kpgf --envelope alice.kpge --public-key bob.kpgp --new-envelope akses-bob.kpge
cargo run --release -- verify --identity bob.kpgr --payload arsip.kpgf --envelope akses-bob.kpge
```

Alice menjalankan dua perintah pertama. Bob menjalankan perintah terakhir setelah menerima **arsip.kpgf dan akses-bob.kpge**. Payload tetap identik. CLI membaca seluruh payload untuk memastikan envelope sumber cocok sebelum membuat envelope baru. API `rewrap_file_key` hanya memerlukan identitas, envelope lama dan kunci publik baru sehingga pemanggil library bertanggung jawab atas pemeriksaan pasangan.

## Batas keamanan

- Semua pemegang DEK dapat memberikan akses lagi. Rewrap mempertahankan akses lama. Untuk membatasi akses ke versi baru, enkripsi ulang dengan DEK baru bagi penerima yang masih diizinkan. Salinan lama tetap dapat dibuka pemegang kunci lama.
- Integritas tidak membuktikan identitas pengirim. Nama file, ukuran dan fingerprint penerima dapat terlihat.
- Versi ini belum diaudit secara independen. Baca [model ancaman](threat-model.md), [keputusan provider](crypto-provider.md), [format payload](payload-spec.md) dan [format envelope](envelope-spec.md).

Lihat juga [Pemulihan identitas dan rotasi kunci](recovery.md).
