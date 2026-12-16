# Pemulihan identitas KripPGC

**Siapkan cadangan sebelum kehilangan kata sandi.** Alice perlu membuka identitas yang masih berfungsi untuk membuat cadangan pertama. Bob tidak membutuhkan kunci pemulihan Alice untuk menerima file.

| Menu | Masukan | Hasil |
|---|---|---|
| 8 · Buat kunci | Lokasi pribadi yang aman | Kunci rahasia tanpa enkripsi, misalnya `E:\alice.kpgk` |
| 9 · Ekspor | Identitas `pribadi.kpgr`, kata sandi saat ini dan kunci dari menu 8 | Cadangan terenkripsi `cadangan.kpgr` |
| 10 · Impor | Cadangan beserta kunci yang cocok dan kata sandi baru | Identitas `pulih.kpgr` untuk menu 3, 4, 7 dan 9 |
| 11 · Rotasi | Pasangan cadangan dan kunci lama | Kunci dan cadangan pengganti untuk identitas yang sama |

~~~mermaid
flowchart TD
    K["8 · Buat kunci .kpgk"] --> E["9 · Ekspor"]
    I["Identitas .kpgr dan kata sandi saat ini"] --> E
    E --> B["Cadangan .kpgr"]
    B --> R["10 · Impor"]
    K --> R
    R --> P["Identitas .kpgr dengan kata sandi baru"]
    B --> T["11 · Rotasi"]
    K --> T
    T --> N["Cadangan baru dan kunci baru"]
    N --> R
~~~

## Latihan pemulihan di PowerShell

Alice sudah membuat identitas lewat menu 1. Contoh ini memakai drive pribadi E untuk kunci. Sesuaikan lokasi dengan perangkatmu. Gunakan folder yang hanya dapat diakses oleh pemilik dan pisahkan media kunci dari cadangan. Kata sandi dimasukkan di terminal.

~~~powershell
cargo run --release -- recovery-key --new-key E:\alice.kpgk
cargo run --release -- export --identity pribadi.kpgr --recovery-key E:\alice.kpgk --new-backup cadangan.kpgr
cargo run --release -- import --backup cadangan.kpgr --recovery-key E:\alice.kpgk --new-identity pulih.kpgr
~~~

Cocokkan fingerprint hasil impor dengan catatan saat membuat identitas. Uji menu 3 memakai `pulih.kpgr`, kata sandi baru, payload lama dan envelope milik Alice. Menu 10 tidak meminta kata sandi lama. Jika kata sandi hilang sebelum ekspor, kunci baru tidak dapat membuka identitas asli.

## Rotasi

~~~powershell
cargo run --release -- rotate --backup cadangan.kpgr --recovery-key E:\alice.kpgk --new-key E:\alice-baru.kpgk --new-backup cadangan-baru.kpgr
~~~

Program memeriksa pasangan lama lalu membuat dan memeriksa pasangan baru di memori. Kedua file ditulis terpisah tanpa menimpa file yang sudah ada. Kegagalan penyimpanan kedua dapat menyisakan kunci baru saja. Setelah sukses, uji impor dari file baru dengan nama tujuan baru dan cek arsip lama sebelum menghentikan penggunaan pasangan lama.

- **Rotasi kunci pemulihan** mempertahankan fingerprint, DEK dan envelope. Pasangan lama tetap dapat memulihkan identitas yang sama. Kunci baru tidak membuka cadangan lama.
- **Rotasi identitas penerima** memerlukan pasangan identitas baru lewat menu 1. Konfirmasikan fingerprint baru kepada pengirim dan gunakan menu 7 pada setiap arsip yang ingin dipertahankan. Siapkan cadangan baru melalui menu 8 dan 9.
- Jika kedua bagian cadangan bocor, anggap identitas lama sudah diketahui pihak lain. Untuk melindungi versi baru dokumen, enkripsi ulang dengan DEK baru bagi penerima yang masih diizinkan. Salinan lama tetap dapat dibuka oleh pemegang kredensial lama.

## Format dan API

`generate_recovery_key()` mengambil 32 byte acak dari OS. KPGK v1 terdiri dari ASCII `KPGK`, byte versi 0x01 dan 32 byte kunci mentah, total 37 byte. Format ini tidak memiliki autentikasi sendiri. Jangan cetak, unggah atau kirim kunci. Siapa pun yang memiliki kunci dan cadangan dapat memulihkan identitas tanpa kata sandi asli.

`export_identity_with_key` dan `import_identity_with_key` memakai [KPGR v1](envelope-spec.md) dengan 32 byte rahasia sebagai masukan Argon2id. Salt dan nonce baru dipilih saat ekspor. Cadangan dan identitas biasa sama-sama 93 byte dan tidak memiliki penanda jenis kredensial. Gunakan nama file berbeda. `rotate_recovery_key` mengembalikan pasangan baru tanpa mengubah input. Pemanggil API bertanggung jawab atas penyimpanan dan verifikasi setelah penulisan.
