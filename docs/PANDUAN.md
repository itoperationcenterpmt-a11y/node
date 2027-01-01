# Panduan pemakaian

Panduan ini mengikuti urutan menu. Tiga peran menentukan apa yang bisa dilakukan. Viewer hanya melihat. Operator juga boleh membuka terminal, menjalankan alat Remote, membuat backup, mengirim konfigurasi, dan mengakui alert. Admin mengelola perangkat, pengguna, kredensial, dan pengaturan.

Di bagian atas ada pemilih site, tombol bahasa, tombol tema, dan tombol keluar. Pemilih site menyaring hampir semua halaman. Di ponsel, pemilih site ada di menu Lainnya.

## Tema dan mode TV

Klik nama Anda > **Theme & Display** untuk memilih satu dari lima tema: Default, Signature, Twin Deck, Wall, atau Floors. Menu dan isi halaman sama di semua tema; yang berbeda adalah susunan dashboard dan mode TV-nya. Terang atau gelap diingat per tema, kecuali Wall yang selalu gelap. Dashboard buatan sendiri dibuka lewat **My dashboards**. Tema awal untuk semua orang diatur admin di Administration > Appearance.

Tombol bergambar layar di bagian atas membuka mode TV dari tema yang aktif. Di mode TV: panah kiri dan kanan mengganti adegan, Space menjeda, F layar penuh, Esc keluar. Untuk TV yang selalu menyala, buka alamat ini di TV: `http://alamat-node:8989/#/overview?theme=wall&tv=1` (ganti `wall` dengan `default`, `signature`, `deck`, atau `floors`).

## Overview

Empat ubin di atas menunjukkan perangkat aktif, alert aktif, skor kesehatan jaringan, dan ketersediaan 24 jam. Skor kesehatan per perangkat dihitung dari ketersediaan, status, CPU, memori, dan alert terbuka, lalu dirata-ratakan. Di bawahnya ada grafik trafik 24 jam, ukuran CPU dan memori, lima perangkat dengan CPU tertinggi, daftar hal yang perlu diperhatikan dari mesin Insight, dan alert yang masih terbuka. Halaman menyegarkan diri tiap 20 detik.

## Daily Checks

Menu Shift > Daily Checks. Kolom kiri diukur NODE, kolom kanan dicentang petugas. **Sign the healthy ones** menandai semua yang hijau sekaligus; yang kuning atau merah tetap harus dilihat satu per satu. Pilih **Issue** bila ada masalah dan tulis apa yang sudah dilakukan, supaya shift berikutnya paham. Admin mengubah daftar cek manual lewat **Edit manual checks** dan pola shift lewat **Shift setup**.

Akun yang dibatasi satu site hanya melihat hasil ukur site-nya dan tidak bisa menandai, karena satu tanda berlaku untuk semua site.

## Port, VLAN, dan IP

Halaman perangkat dan Interfaces menampilkan jenis port, misalnya `access 20` atau `trunk native 1, allowed 10,20,30`, dan IP port. Sumbernya SNMP (butuh kredensial SNMP di perangkat) dan backup konfigurasi terakhir. Bila keduanya tidak ada, kolom itu tidak muncul. Port yang ditulis miring di Topology adalah dugaan NODE dan belum dipastikan LLDP, CDP, atau Anda.

Kalau VLAN dan IP kosong, baca catatan kuning di atas daftar port. Sebab yang paling sering: database di-restore dari server lain sehingga login SNMP terkunci (lihat INSTALL.md, bagian memindahkan data). Setelah login SNMP bisa dibaca, tekan **Read all ports** di halaman Interfaces; tanpa itu NODE membacanya sendiri tiap jam.

### Port yang menganggur dan riwayat port

Interfaces > **Unused ports** menampilkan port fisik yang tidak dipakai. Kata "at least" (minimal) di depan jumlah hari berarti NODE belum tahu keadaan sebelum switch menyala atau sebelum mulai memantau, jadi angka harinya bisa lebih besar. Port yang menuju perangkat lain atau ditandai tidak dihitung menganggur.

Interfaces > **Changes** mencatat perubahan VLAN, kecepatan, IP, agregat, perangkat, dan tetangga selama 365 hari. VLAN, IP, dan perangkat dibaca tiap jam, jadi perubahan yang dibatalkan di antara dua pembacaan tidak tercatat. Perubahan pada uplink atau port yang ditandai membuka alert yang menutup sendiri setelah sehari. Matikan dengan `port_change_alerts` = `false`.

## Find a Device

Network > **Find a Device**. Ketik IP, MAC (semua bentuk penulisan), atau nama komputer. Hasilnya switch, port, VLAN, sejak kapan, dan jalur sampai firewall dan ISP. MAC diambil dari tabel switch tiap jam dan disimpan 30 hari, jadi perangkat yang baru dicolok muncul paling lambat satu jam kemudian. Bila beberapa MAC ada di satu port, biasanya ada switch tanpa manajemen, access point, atau host virtual di sana.

## Topology

**Print** membuka pilihan cabang, ukuran kertas, nomor dokumen, dan isi. Pilih "Save as PDF" di jendela cetak browser untuk menyimpan PDF. Logo dan nama perusahaan diambil dari Administration > Appearance dan Settings; selama kosong, logo NODE yang dipakai.

Tombol **n without a port** berisi link yang portnya tidak bisa ditemukan sendiri. Pilih portnya sekali, dan gambar serta cetakan langsung memakainya.


Peta dibuat otomatis dari LLDP dan CDP. Garis berwarna teal berarti utilisasi normal, kuning di atas 80 persen, merah di atas 95 persen atau putus. Lingkaran putus-putus kuning di sekeliling sebuah node menandai titik tunggal kegagalan. Angka merah di pojok node adalah jumlah alert aktifnya. Node berlabel tanda tanya adalah tetangga yang terlihat lewat LLDP tetapi belum menjadi perangkat terpantau.

Geser latar untuk menggeser peta, gulir atau cubit untuk zoom, dan tarik sebuah node untuk memindahkannya. Ketuk node untuk membuka panel samping dengan status, skor, tetangga, dan jalan pintas ke detail, SSH, dan Tools. Re-layout menghitung ulang tata letak. Rediscover links membaca ulang tabel tetangga dari semua perangkat SNMP.

Akar pohon ditentukan dari perangkat berperan core. Bila tidak ada, dipakai perangkat dengan koneksi terbanyak. Anda bisa memaksa akar lewat pengaturan `topology_root_hint` dengan nama perangkat.

## Insights

Daftar temuan yang dihitung ulang tiap lima menit. Setiap temuan membawa keyakinan, bukti, tindakan, dan dampak. Jenisnya adalah anomali (nilai jauh di luar kebiasaan), kapasitas (perkiraan hari sampai link melewati ambang), titik tunggal kegagalan, link naik-turun, alert berisik, tetangga tak terkelola, dan perangkat tanpa backup baru. Tombol Analyze now menjalankan analisis seketika.

## Alerts

Setiap alert punya bagian Analysis: dugaan penyebab dengan persentase keyakinan, bukti yang mendukungnya, tindakan yang disarankan, dan dampak. Saat sebuah perangkat induk mati, alert perangkat di bawahnya tidak membanjiri daftar. Alert itu dikelompokkan di bawah alert induk dan bisa dibuka dari sana. Operator dapat mengakui (Acknowledge) atau menyelesaikan (Resolve) alert. Alert yang kondisinya sudah pulih ditutup sendiri.

Alert yang dihasilkan: perangkat tidak terjangkau, latensi tinggi, packet loss, CPU dan memori melewati ambang, port naik turun, dan utilisasi port tinggi. Semua ambang ada di Admin > Settings.

Kapan alert dibuka dan ditutup diatur di Administration > Notifications > **Alert rules**. Satu ping yang hilang tidak membuka alert. Tanda **Comes and goes** berarti masalahnya sudah kembali beberapa kali; alert itu baru ditutup setelah 30 menit tenang. **Escalated** berarti tidak ada yang menekan Acknowledge dalam 15 menit. Bila banyak cabang terganggu pada saat yang sama, periksa dulu jalur internet NODE sendiri.

## Perangkat baru

Network > Clients > **New devices** menampilkan kartu jaringan yang belum pernah terlihat. Tekan **This is ours** untuk perangkat yang dikenal, atau **Find** untuk melihat switch dan portnya. Admin memilih VLAN yang membuka alert lewat **Choose VLANs**, misalnya VLAN server, kamera, dan manajemen. Ponsel dengan alamat MAC acak tidak ikut didaftar.

## Laporan bulanan

Reports > **Monthly report**: pilih bulan dan cabang, lalu **Print or save as PDF**. Target ketersediaan diatur di Settings (`sla_target`). Hari tanpa pengukuran dikosongkan. Waktu saat NODE sendiri terputus tidak dihitung dan lamanya disebutkan. Nama dan logo perusahaan diambil dari Administration > Appearance.

## Devices

Tabel semua perangkat dengan status, skor, CPU dan memori. Admin dapat menambah perangkat manual atau lewat Discover. Halaman detail menampilkan ukuran CPU dan memori, grafik metrik apa pun yang tersedia untuk rentang satu jam sampai 14 hari, alert dan insight perangkat itu, tetangga, kejadian terbaru, dan tabel interface. Dari sini Anda membuka SSH, Telnet, berkas RDP, atau antarmuka web perangkat.


## Remote

Tab Ping, Traceroute, TCP port, DNS, dan SNMP bekerja terhadap perangkat terdaftar atau host bebas. Pada SNMP, isi OID numerik, mis. `1.3.6.1.2.1.1.1.0`, dan pilih GET atau WALK. Tab Multi-device commands menjalankan perintah baca-saja ke banyak perangkat sekaligus. Perintah yang tidak diawali salah satu awalan baca-saja pada profil OS ditolak di sini, termasuk yang mengandung `;`, `&`, atau backtick.

Traceroute dan ping butuh programnya di server. Docker image sudah membawanya.

## SSH

Pilih perangkat, pilih SSH atau Telnet, lalu Connect. Tombol perintah cepat di atas terminal berasal dari profil OS perangkat dan mengirim perintahnya ke sesi yang aktif. Untuk perangkat simulasi, terminal menjawab beberapa perintah `show` sederhana supaya fitur ini bisa dicoba tanpa perangkat. Setiap sesi dicatat di audit log, tetapi isi sesi tidak direkam.

SSH memakai kredensial yang dipasang pada perangkat, berupa kata sandi atau kunci privat. Pengguna tidak perlu mengetik kata sandi perangkat. Karena itu siapa pun yang berperan operator bisa masuk ke perangkat itu. Atur peran dengan hati-hati.

## Configure

Tab Backups menyimpan snapshot konfigurasi. Backup berjalan otomatis tiap 24 jam, atau manual dari tombol Back up. Snapshot hanya disimpan kalau isinya berubah setelah baris yang berubah-ubah (jam, nomor build) dibuang. Pilih dua snapshot dan tekan Compare selected untuk melihat diff. Perubahan yang terdeteksi juga tercatat sebagai kejadian, dan mesin analisis memakainya untuk mengaitkan lonjakan CPU dengan perubahan konfigurasi.

Tab Push mengirim perintah ke banyak perangkat. Tulis perintah atau pilih template, dengan variabel seperti `{{ntp_ip}}`. Variabel `name`, `ip`, `site`, `vendor`, dan `model` terisi otomatis dari perangkat, sisanya diminta sebagai isian. Tekan Preview untuk melihat perintah persis per perangkat, termasuk baris masuk dan keluar mode konfigurasi dari profil OS. Pengiriman nyata meminta Anda mengetik jumlah perangkat. Tiap perangkat di-backup sebelum dan sesudah, dan hasilnya beserta diff tersimpan di tab Jobs. Perintah seperti `reload`, `erase`, dan `format` ditolak di sini; jalankan lewat terminal bila memang perlu.

Tab Compliance menjalankan aturan regex pada backup terbaru tiap perangkat. Aturan bisa berupa teks yang harus ada atau yang tidak boleh ada, dan bisa dibatasi pada satu profil OS. Dua aturan awal memeriksa community SNMP `public` dan Telnet yang menyala.

Tab Templates (admin) mengelola template.

## Admin

Users: peran dan status akun. Peran View Only melihat semua pemantauan tanpa SSH, tools, dan konfigurasi. Credentials: kredensial SNMP dan SSH, tersimpan terenkripsi dan tidak pernah ditampilkan lagi. Settings: semua ambang dan jadwal. OS profiles: perintah backup, paging, masuk dan keluar mode konfigurasi, perintah simpan, awalan baca-saja, perintah cepat, serta OID CPU dan memori opsional per keluarga OS. Sesuaikan di sini bila vendor Anda memakai sintaks lain, tanpa mengubah kode. Notifications: kanal webhook dan email. Integration: token API. Audit log: siapa melakukan apa. Demo data: reset atau hapus data simulasi.

CPU dan memori dibaca dari HOST-RESOURCES-MIB. Bila perangkat memakai MIB vendor untuk CPU, isi OID CPU di profilnya dan metrik itu dipakai sebagai gantinya.

## Notifikasi

Administration > Notifications punya enam bagian: Receivers, Groups, Reports & messages, Channels, Rules, dan Delivery log.

**1. Siapkan kanal (Channels)**

- **Telegram**: buat bot lewat @BotFather, tempel tokennya, tekan Connect. Masukkan bot ke grup lalu kirim `/start@nama_bot` di grup itu. Grupnya muncul di halaman; tekan Add. Pakai bot yang tidak dibaca aplikasi lain, termasuk TERA. Bot ini sama dengan bot ChatOps di Integrations.
- **WhatsApp**: isi `WAHA_API_KEY` di `.env` dengan teks acak yang panjang, jalankan `docker compose --profile whatsapp up -d`, lalu `docker compose up -d app`. Tekan Show QR code dan pindai dari WhatsApp > Perangkat tertaut. Ini bukan layanan resmi WhatsApp, jadi pakai nomor terpisah.
- **Email**: alamat server SMTP, port, enkripsi, dan pengirim. Untuk server internal dengan sertifikat buatan sendiri, pilih "STARTTLS, certificate not checked".
- **Webhook**: JSON ke sistem lain, lengkap dengan analisis. Bahasanya mengikuti `notify_lang` di Settings.

**2. Susun grup (Groups)**. Grup adalah kumpulan jenis alert. Ubah nama dan isinya sesuai pembagian tim. Satu jenis boleh masuk beberapa grup.

**3. Tambah penerima (Receivers)**. Pilih grup, lokasi, tingkat alert, dan laporan. Tanpa grup berarti semua jenis; tanpa lokasi berarti semua cabang dan NODE sendiri. Penerima yang dibatasi lokasi juga mendapat laporan untuk lokasi itu saja. Centang "Critical alerts nobody acknowledged" untuk koordinator atau atasan: mereka diberi tahu saat alert kritis tidak ditanggapi. Nama dan nomor telepon koordinator yang bertugas diambil dari halaman Shift.

**4. Laporan**. Laporan shift dikirim lima menit setelah pergantian shift; harian, mingguan (Senin), dan bulanan (tanggal 1) pada jam di Rules. Bila NODE mati pada jam itu, laporan masih dikirim sampai empat jam sesudahnya. Lihat isinya lebih dulu di Reports & messages.

**5. Perintah Telegram**. Di penerima Telegram, pilih Commands: *View only* untuk bertanya, *View and acknowledge* bila juga boleh menandai alert sedang ditangani. Di grup, semua anggota bisa memakainya. Jawabannya dibatasi pada lokasi penerima itu. Contoh: `/status`, `/status lembar`, `/alerts gresik`, `/isp`, `/ping lembar`, `/find 10.0.0.1`, `/report daily`. Kirim `/help` untuk daftarnya. Chat yang tidak terdaftar tidak dijawab.

**Koordinasi ke ISP** hanya disebut untuk perangkat berperan interchange atau yang bernama ISP. Alert lain berisi langkah pengecekan untuk tim teknis internal. Bila link ISP belum dikenali, betulkan peran perangkatnya di Devices.

Supaya tidak membanjiri: alert menunggu 20 detik dan digabung bila lebih dari tiga, gangguan yang selesai sebelum terkirim tidak dikirim, dan gangguan sama yang berulang ditunda. Jam tenang hanya menahan alert yang tidak kritis.

Database yang dipulihkan di server lain tidak mengirim apa pun sampai admin menekan **Send from this server**. Hal yang sama terjadi bila database PROD dipindah ke server database baru, jadi periksa halaman ini sesudahnya.
