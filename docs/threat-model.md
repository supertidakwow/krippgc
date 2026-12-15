# Model ancaman KripPGC v1

Berlaku untuk crate 0.1.0, implementasi acuan 0a4fe43. Model ini mengasumsikan perangkat pengirim dan penerima tepercaya saat operasi berlangsung, sumber acak OS sehat, dan fingerprint penerima diverifikasi melalui kanal independen.

## Aset dan batas kepercayaan

Plaintext, seed identitas, frasa sandi, shared secret, kunci pembungkus (KEK) dan kunci data (DEK) harus rahasia. Satu DEK baru dipakai untuk satu payload. Satu identitas bisa membuka banyak envelope. Kebocoran seed berdampak pada semua envelope yang ditujukan ke identitas itu.

Aplikasi memilih penerima dan tujuan output. KripPGC memproses byte di dalam proses aplikasi. Direktori kunci, jaringan, penyimpanan dan semua input parser dianggap dapat dimanipulasi. KPGP boleh dipublikasikan. KPGF dan KPGE boleh melewati penyimpanan tak tepercaya. KPGR harus dibatasi aksesnya karena bisa disalin untuk menebak sandi secara offline.

| Ancaman | Kontrol v1 | Risiko tersisa dan tindakan aplikasi |
|---|---|---|
| Penyadap menyimpan ciphertext untuk dekripsi kuantum kelak | X-Wing menggabungkan ML-KEM-768 dan X25519 | Ketahanan bergantung pada asumsi keamanan komponen dan combiner. Kompromi seed kemudian tetap membuka arsip lama. |
| Direktori mengganti kunci penerima | SHA-256 atas seluruh KPGP dan validasi kunci | Cocokkan fingerprint dengan penerima sebelum wrap dan rewrap. Fingerprint dari direktori yang sama tidak membuktikan identitas. |
| Storage mengubah envelope, menyisipkan atau mengurutkan ulang frame | Header KPGE terikat ke HKDF dan AEAD. Nonce frame memakai indeks, akhir stream memerlukan tag | Hentikan proses pada kegagalan. Jangan publikasikan hasil parsial. |
| Penyerang mengganti seluruh pasangan file dan envelope atau memutar ulang versi lama | V1 memeriksa konsistensi DEK dan tag | Siapa pun dengan public key dapat membuat pasangan baru yang valid. Jika asal dan kesegaran penting, verifikasi manifest bertanda tangan berisi ID objek, revisi dan hash kedua record, lalu cek revisi terhadap penyimpanan tepercaya. |
| Mantan penerima menyimpan DEK atau envelope lama | Rewrap mengubah penerima salinan baru | Untuk membatasi akses berikutnya, enkripsi ulang dengan DEK baru dan distribusikan hanya kepada penerima sah. Salinan lama tidak bisa ditarik kembali. |
| Cadangan identitas dicuri | Argon2id dan AEAD | Gunakan frasa sandi unik berentropi tinggi. Ganti identitas dan DEK terdampak jika seed diduga bocor. |
| Input berbahaya menghabiskan sumber daya | Frame dibatasi, record kunci berukuran tetap | Batasi total byte, waktu, jumlah permintaan dan impor paralel. Setiap impor valid secara struktural dapat memicu Argon2id 64 MiB. |

## Hal yang tidak dijamin

Ukuran, jumlah frame, waktu akses dan fingerprint penerima terlihat. Tidak ada anonimitas, autentikasi pengirim, forward secrecy, pemulihan sandi yang hilang, atau jaminan ketersediaan. Zeroization mengurangi masa hidup beberapa rahasia, tetapi tidak melindungi proses yang sudah dikuasai, swap atau crash dump.

Aplikasi harus menghindari pencatatan rahasia, menghapus output sementara saat gagal, dan menyamarkan rincian kesalahan autentikasi pada antarmuka publik. Uji negatif tersedia di [engine.rs](../tests/engine.rs). Audit implementasi, pengujian side-channel dan evaluasi terhadap perangkat target masih diperlukan sebelum membuat klaim keamanan produksi.
