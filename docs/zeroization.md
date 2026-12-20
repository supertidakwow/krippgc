# Bukti penghapusan memori KripPGC

Melepas memori memberi izin kepada sistem untuk memakai ruang itu lagi. Zeroization menimpa isinya dengan nol sebelum ruang tersebut dilepas. Pengujian ini menghitung byte yang masih bernilai selain nol tanpa mencetak rahasia.

## Ulangi dari direktori krippgc

Jalankan di PowerShell atau terminal dengan Rust terpasang. Tes membuat data sendiri dan tidak memerlukan kunci atau file pribadi.

```powershell
cargo test --locked --release zeroization -- --nocapture
cargo test --locked --release --manifest-path bindings/flutter/rust/Cargo.toml zeroization -- --nocapture
```

## Penghapusan otomatis saat keluar dari fungsi

Hasil pada Linux x86-64 dengan rustc 1.100.1 dan zeroize 1.9.2 dalam mode release. Kedua kolom angka menghitung byte nonnol pada alokasi yang sama.

| Skenario | Sebelum | Tepat sebelum dilepas |
|---|---:|---:|
| Kontrol tanpa penghapusan | 65.536 | 65.536 |
| Enkripsi gagal membaca setelah buffer terisi | 65.536 | 0 |
| Dekripsi berhasil | 65.536 | 0 |
| Dekripsi gagal memverifikasi tag akhir | 65.536 | 0 |
| Kata sandi masuk ke Rust saat pembuatan identitas berhasil | 24 | 0 |
| Kunci pemulihan masuk ke Rust saat format KPGK ditolak | 37 | 0 |

[Tes stream](../tests/zeroization.rs) dan [tes bridge](../bindings/flutter/rust/src/lib.rs) menandai satu buffer berisi pola uji 0xA5. [Allocator khusus tes](../audit/zeroization.rs) mencocokkan alamat dan ukuran, lalu membaca setiap byte dengan `read_volatile` sebelum memanggil `System.dealloc`. Tes gagal bila pengamatan terlewat atau hasil berbeda. Kode pengamatan tidak ikut dalam library produksi.

**Uji pembanding tambahan.** Di salinan sementara proyek, penggantian `Zeroizing::new(vec![0; CHUNK])` dengan `vec![0; CHUNK]` di `src/stream/decrypt.rs` membuat tes dekripsi gagal. Pengamat menemukan 65.536 byte nonnol saat mengharapkan 0. Ini menunjukkan bahwa tes mendeteksi hilangnya penghapusan otomatis.

Pada kasus tag akhir rusak, satu frame sudah berhasil didekripsi. Buffer internal kembali nol, tetapi aplikasi tetap harus membuang hasil yang sudah diterima jika verifikasi akhir gagal.

## Penghapusan eksplisit untuk kunci

[Tes kunci](../src/lib.rs) memeriksa bahwa setiap nilai mengandung byte nonnol, memanggil `zeroize()`, lalu memeriksa semua byte saat objek masih hidup. Seluruh byte menjadi nol pada seed identitas (32), kunci privat X-Wing (2.432), shared secret (32), kunci pembungkus (32), DEK (32), dan hasil ekspor KPGK (37).

Tes juga mensyaratkan trait `ZeroizeOnDrop` saat kompilasi. Pengamatan langsung untuk keenam nilai ini terbatas pada pemanggilan eksplisit. Tes tidak membaca lokasi stack setelah objek dihancurkan.

## Batas bukti

Tes bridge memanggil fungsi Rust langsung. Salinan di Dart, serialisasi Flutter Rust Bridge, dan KPGK yang dikembalikan ke aplikasi berada di luar pengukuran. Aplikasi perlu menimpa buffer sensitif yang dikuasainya setelah selesai menggunakannya.

Pengukuran ini tidak mencakup seluruh RAM, salinan sementara provider kriptografi, area kerja Argon2, register CPU, swap, atau crash dump. Proses yang dihentikan paksa dapat melewati Drop. Jalankan ulang tes pada platform dan konfigurasi compiler yang akan dirilis.

## Uji file pribadi di Windows

Jalankan dari folder proyek. Ganti lokasi foto sesuai perangkatmu.

```powershell
$env:KRIPPGC_TEST_FILE = 'C:\Foto\contoh.jpg'
cargo test --locked --release --test zeroization -- --nocapture
Remove-Item Env:KRIPPGC_TEST_FILE
```

Baris "Asli ... byte" dan "Hasil identik byte demi byte" menandakan file ikut diuji. Tanpa variabel tersebut hanya pengujian sintetis yang berjalan. Pilih foto berukuran kecil karena tes memuat seluruh file ke RAM.

Tes menghasilkan identitas sementara, mengenkripsi file, membungkus DEK, lalu membuka DEK untuk membandingkan setiap frame hasil dekripsi dengan file asli. Tes kedua merusak tag akhir dan memastikan autentikasi gagal. Tidak ada salinan foto yang ditulis ke disk oleh tes.

Angka awal menghitung byte nonnol pada frame plaintext pertama. Angka akhir menghitung seluruh buffer dekripsi 65.536 byte tepat sebelum dilepas, termasuk ruang yang dipakai ulang untuk frame berikutnya. Pengukuran ini tidak melacak setiap salinan foto dalam proses.
