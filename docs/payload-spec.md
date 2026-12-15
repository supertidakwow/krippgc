# Spesifikasi payload KPGF v1

KPGF memuat satu stream terenkripsi. DEK adalah 32 byte acak baru per payload. [Envelope KPGE](envelope-spec.md) disimpan terpisah. Semua offset dimulai dari nol, rentang memakai batas akhir eksklusif, dan integer unsigned diserialisasi big endian. Tidak ada padding.

| Offset absolut | Panjang byte | Nilai |
|---|---:|---|
| 0..4 | 4 | ASCII KPGF, hex 4b 50 47 46 |
| 4..5 | 1 | 01 |
| 5..21 | 16 | Prefix acak baru dari OS |
| 21..EOF | variabel | Nol atau lebih frame data, tepat satu frame akhir |

## Frame

| Offset relatif | Panjang byte | Isi |
|---|---:|---|
| 0..4 | 4 | L, panjang ciphertext tanpa tag |
| 4..4+L | L | Ciphertext XChaCha20-Poly1305 |
| 4+L..20+L | 16 | Tag autentikasi |

Frame data harus memiliki L dalam 1 hingga 65536. Pembacaan pendek diperbolehkan di posisi mana pun. L nol hanya untuk frame akhir, termasuk pada file kosong. Urutan implisit i dimulai dari 0 dan naik satu untuk setiap frame termasuk akhir. Indeks tidak disimpan dan tidak boleh berputar kembali ke nol.

~~~text
nonce_i = prefix[16] || BE64(i)
AAD_i   = 4b 50 47 46 01 || BE32(L)
(C_i, tag_i) = XChaCha20Poly1305.Seal(DEK, nonce_i, plaintext_i, AAD_i)
~~~

Prefix terikat melalui nonce. Untuk data tiga byte dalam satu frame, AAD pertama adalah 4b5047460100000003 dan AAD akhir 4b5047460100000000. Sufiks nonce masing-masing 0000000000000000 dan 0000000000000001. Ukuran total 64 byte. Secara umum ukuran adalah 41 + jumlah byte plaintext + 20 kali jumlah frame data. File kosong berukuran 41 byte.

## Aturan pembaca

1. Baca tepat 21 byte header. Tolak magic dan versi lain tanpa mencoba suite alternatif.
2. Baca panjang. Tolak L di atas batas sebelum membaca body. Baca tepat L byte dan tag 16 byte. Bentuk nonce serta AAD sesuai indeks saat ini.
3. Verifikasi tag sebelum menulis plaintext frame. Untuk L positif lanjut ke frame berikutnya. Jika indeks habis tanpa akhir, gagalkan stream.
4. Untuk L nol, verifikasi tag dan pastikan EOF langsung. Tolak byte tambahan, penggabungan dua KPGF dan stream yang berhenti sebelum frame akhir. Pada koneksi persisten, berikan reader yang dibatasi panjang record.
5. Nyatakan sukses hanya setelah flush berhasil. Kesalahan format menghasilkan Format, tag salah menghasilkan Authentication, dan kegagalan baca atau tulis termasuk UnexpectedEof dapat menghasilkan Io.

Pembaca menggunakan buffer data 64 KiB. Ukuran total file tetap perlu dibatasi pemanggil. Karena frame sebelumnya mungkin sudah ditulis ketika verifikasi terakhir gagal, gunakan file sementara privat dan lakukan rename atomik setelah sukses. Jangan jalankan atau publikasikan output parsial.

## Perilaku implementasi Rust

Encoder menggabungkan pembacaan pendek hingga 65536 byte atau EOF. Ini dapat menunda keluaran untuk pipe yang masih terbuka. Decoder tetap menerima frame pendek di tengah stream dari encoder lama. Pemeriksaan EOF setelah tag terakhir mengulang pembacaan jika menerima Interrupted.

Gunakan `decrypt_file_atomic(input, destination, &dek)` untuk tujuan berupa path di direktori tepercaya. Helper membuat file sementara di direktori yang sama, memverifikasi seluruh stream, menjalankan sync_all pada file, lalu mengganti tujuan secara atomik. Jika autentikasi gagal, tujuan lama tetap utuh. File sementara berisi plaintext dan bisa tertinggal jika proses mati mendadak. Izin file tujuan mengikuti file sementara. Helper tidak melakukan fsync direktori.
