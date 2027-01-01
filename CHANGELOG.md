# Changelog

Every change to NODE is listed here. Changes made inside a running system (devices, IPAM, roster, users, settings, scans, remote sessions) are recorded in Admin > Audit log.

## 2.10.4

- **Event Logs, tampilan grup** untuk 24 jam terakhir (semua log, dan hanya error) disiapkan di belakang layar setiap 10 menit, mulai dua menit setelah NODE menyala. Sebelumnya pembukaan pertama menunggu disk sekitar 20 detik.
- **Filter Critical, Error, dan sumber log yang jarang (misalnya trap)** punya indeks kecil sendiri, jadi tidak lagi menyisir log seharian. Indeksnya dibuat di belakang layar setelah pembaruan.

## 2.10.3

- **Event Logs, tampilan grup** tidak lagi gagal setelah 30 detik di server dengan jutaan log. Log dibaca satu kali, bukan dua kali, dan tidak lagi diurutkan di disk. Kalau log yang cocok sangat banyak, grup mencakup 100.000 log terbaru (sebelumnya 300.000), dan halamannya menuliskan itu.

## 2.10.2

- **SOC Monitoring dan Threat Analyst** tetap cepat di server dengan disk lambat. Log serius, log VPN, dan sign-in yang gagal kini punya salinan kecil sendiri. Sebelumnya baris-baris itu dicari satu per satu di tabel puluhan GB, dan di server besar halamannya gagal setelah dua sampai tiga menit.
- **Hitungan awal setelah pembaruan** membaca log lama bergantian, bukan bersamaan, supaya disk tetap longgar. Log dua hari terakhir didahulukan.

## 2.10.1

- **Halaman keamanan dan dashboard jauh lebih cepat**: log firewall dan event log kini dihitung sekali saat masuk, lalu semua halaman membaca hasil hitungannya. Sebelumnya tiap halaman menghitung ulang jutaan baris, di server besar tidak pernah selesai, dan ikut memperlambat halaman lain. Log baru ikut terhitung dalam sekitar setengah menit.
- **Setelah pembaruan ini** log yang sudah tersimpan dihitung satu kali di belakang layar, dari yang terbaru. Selama itu SOC Monitoring dan Event Logs menuliskan sejak kapan angkanya lengkap. Pembersihan log lama menunggu sampai hitungan selesai, paling lama dua jam.
- **Threat Analyst**: antrean tidak lagi gagal setelah 30 detik.
- **Insights**: pemeriksaan log keamanan tidak lagi gagal di server dengan jutaan log.
- **Ringkasan log harian** dihitung dari tabel yang sama, bukan membaca ulang satu sampai tiga hari log setiap beberapa jam.
- **SLA Board** membaca catatan harian untuk hari yang sudah lewat. Jendelanya kini hari penuh ditambah hari ini.
- **Dashboard, port, laporan bulanan, dan Endpoint Protection**: angka yang berat disimpan sebentar dan diperbarui di belakang layar. Permintaan yang sama dari satu layar digabung, dan browser tidak lagi menanyakan tiap berkas tampilan pada setiap kunjungan.
- **Cadangan database** dibuat lebih cepat. Tabel hitungan tidak ikut dicadangkan karena bisa dihitung ulang dari log.
- Pencarian yang terlalu berat kini memberi pesan yang jelas: pilih waktu yang lebih pendek.

## 2.10.0

- **Lima tema**: Default (tampilan yang sekarang), Signature, Twin Deck, Wall, dan Floors. Tiap tema punya kerangka, dashboard, dan warna terang atau gelapnya sendiri. Menu, halaman, dan kata-katanya sama di semua tema.
  - **Signature**: wordmark NODE menjadi alat ukur, jaringan di kiri dan keamanan di kanan.
  - **Twin Deck**: jaringan di sisi terang dan keamanan di sisi gelap, berdampingan.
  - **Wall**: peta seluruh cabang memenuhi layar, selalu gelap.
  - **Floors**: satu jalur untuk tiap bidang, dari link internet sampai shift.
- **Memilih tema**: klik nama Anda > Theme & Display, atau Ctrl K lalu ketik "theme". Admin menentukan tema awal untuk semua orang di Administration > Appearance. Pilihan tiap orang tetap miliknya.
- **Mode TV per tema**: tiap tema punya adegan TV sendiri yang berganti otomatis, bisa dijeda, dan menyesuaikan layar 1920 sampai ultrawide. Tombolnya ada di bagian atas bersama Full screen. Untuk TV yang selalu menyala, tambahkan `?theme=wall&tv=1` di belakang `#/overview`.
- **Peta layar penuh dan SOC TV** mengikuti warna tema dan menampilkan wordmark NODE.
- **Dashboard buatan sendiri** tetap ada di semua tema, di My dashboards.
- **Tema Default dirapikan**: kotak cabang mengisi baris penuh, kartu ringkasan tidak lagi memanjang kosong, nama shift mengikuti bahasa, dan jam memakai format 24 jam.
- **Halaman keamanan lebih cepat**: daftar firewall, ringkasan log, dan data dashboard tidak lagi menghitung ulang jutaan baris log setiap dibuka. Sebelumnya halaman itu bisa gagal setelah 30 detik.

## 2.9.2

- **Cadangan besar bisa dipulihkan lagi**: cadangan yang isinya lebih dari 8 GB ditolak saat restore dan saat uji mingguan. Batasnya kini mengikuti ukuran berkasnya.
- **Pemantauan tidak lagi berhenti saat cadangan dibuat**: cadangan berjalan di jalur sendiri. Bila gagal, dicoba lagi satu jam kemudian.
- **Uji restore lebih ringan**: log mentah dimuat sebagian dan sisanya dibaca sampai habis, supaya disk server tidak penuh. Tabel lain dimuat seluruhnya.
- **Unggah cadangan** sampai 5 GB, sebelumnya 500 MB.

## 2.9.1

- **Peran View Only** (Administration > Users & Roles): melihat semua pemantauan, keamanan, dan inventaris, tanpa SSH, remote desktop, network tools, konfigurasi, dan pengaturan. Batasnya dijaga server, bukan hanya disembunyikan di tampilan.
- **Koordinasi ke ISP hanya untuk link ISP**: perangkat berperan interchange atau bernama ISP. Alert lain mengarah ke pengecekan oleh tim teknis internal, di pesan, laporan, dan halaman Insights.
- **Perintah Telegram**: `/status`, `/alerts`, `/down`, `/isp`, `/site`, `/find`, `/ping`, `/ack`, `/sla`, `/report`, `/duty`, `/help`, serta tombol Acknowledge di pesan alert. Dinyalakan per penerima, mengikuti lokasinya; tanda Acknowledge tercatat di audit.
- **Pesan berbahasa Inggris** sebagai bawaan. Bahasa Indonesia tetap bisa dipilih di Rules.
- **Semua jenis pesan diperiksa ulang**: setiap jenis alert punya kalimat mulai dan kalimat pulih sendiri, gangguan yang sama di banyak cabang diceritakan sekali, dan contoh semua pesan ada di Reports & messages.
- **Perbaikan**: nama pengguna yang mengandung "fan" tidak lagi memicu alert hardware, konfigurasi yang kembali sesuai acuan mengirim kabar pulih, dan salinan database di server lain tidak ikut membaca bot.

## 2.9.0

- **Notifikasi ke Telegram, WhatsApp, dan email** (Administration > Notifications), dengan cara kerja yang sama seperti TERA. Tiap penerima memilih grup alert, lokasi, tingkat, dan laporan. Kanal webhook yang lama tetap berjalan dengan isi yang sama.
- **Grup jenis notifikasi**: 17 jenis alert disusun dalam enam grup awal yang bisa diubah, ditambah, atau dihapus. Perubahan grup langsung berlaku bagi penerimanya.
- **Laporan otomatis**: laporan shift setelah tiap pergantian shift, harian, mingguan (Senin), dan bulanan (tanggal 1). Pratinjau teks chat dan emailnya ada di Reports & messages, memakai angka nyata.
- **Tidak membanjiri**: gangguan yang mulai bersamaan digabung, gangguan yang selesai sebelum terkirim tidak dikirim, gangguan sama yang berulang ditunda, dan jam tenang menahan alert yang tidak kritis. WhatsApp dibatasi per jam dan per hari.
- **Riwayat kirim 90 hari**: pesan yang gagal dicoba lagi otomatis, dan alasannya tertulis.
- **Aman untuk server uji**: database yang dipindah ke server lain tidak mengirim apa pun sampai admin menyalakannya di sana.

## 2.8.2

- **Overview dan laporan lebih cepat**: Overview dibuka dalam sepersekian detik, sebelumnya beberapa detik. Laporan bulanan sepuluh kali lebih cepat dengan angka yang sama.
- **Telnet masuk Session Audit**: sesi Telnet lewat NODE kini tercatat seperti SSH, dengan perintah dan transkripnya. Jawaban atas permintaan password tetap tidak dicatat.
- **Keamanan**: FastAPI, Starlette, dan cryptography dinaikkan ke versi tanpa celah yang diketahui. Paramiko tetap di 3.5 karena versi 5 tidak lagi bisa menyambung ke switch lama.
- **Perbaikan**: terminal yang ditutup mendadak tidak lagi menulis galat di log.

## 2.8.1

- **Alert serangan password VPN**: satu alert kritis saat login GlobalProtect gagal 500 kali atau lebih dalam 30 menit. Selesai sendiri setelah 30 menit di bawah batas. Batasnya di Administration > Notifications > Alert rules; 0 mematikannya.
- **SOC Monitoring lebih cepat**: halaman memakai hasil yang disiapkan di latar, jadi tidak lagi menunggu hitungan jutaan log atau berakhir `Internal Server Error`. Database diberi memori bersama 512 MB (`shm_size` di `docker-compose.yml`).
- **Cadangan selalu utuh**: berkas baru diberi nama setelah selesai ditulis.
- **Laporan bulanan** terisi sejak aplikasi menyala, tidak menunggu satu jam.
- **Cadangan konfigurasi**: dashboard hanya menghitung perangkat yang punya login SSH, sama dengan laporan dan Daily Checks.
- **Detection Rules**: keterangannya dibetulkan; kecocokan aturan tidak membuka alert.

## 2.8.0

- **Alert lebih tenang**: loss, latency, CPU, memori, dan beban link dinilai selama 5 menit, bukan dari satu ping. Perangkat atau link harus mati 2 menit sebelum alert dibuka, dan normal 5 menit sebelum alert ditutup. Masalah yang kembali dalam 30 menit membuka alert yang sama; yang terus hilang timbul tetap terbuka. Gangguan yang sama di banyak perangkat atau cabang diberitahukan sekali, beserta dugaan sebabnya. Semua angka ada di Administration > Notifications > **Alert rules**.
- **Eskalasi**: alert kritis yang tidak ditanggapi selama 15 menit dikirim ke kanal bertanda **Escalation**, lengkap dengan tim dan koordinator yang bertugas.
- **Pengawas NODE**: NODE mengirim tanda hidup ke sistem lain, memberi tahu kanal bila pengukuran berhenti, dan menyediakan `/api/health/polling` untuk monitor luar.
- **Perangkat baru** (Network > Clients > New devices): kartu jaringan yang belum pernah terlihat, dengan switch dan portnya. VLAN yang diawasi membuka alert. Tujuh hari pertama di tiap cabang dipakai untuk mengenali perangkat yang sudah ada.
- **Uji restore**: tiap minggu cadangan terbaru dimuat ke database sementara lalu dihapus lagi. Hasilnya tampil di halaman Backup dan Daily Checks.
- **Laporan bulanan** (Reports > Monthly report): dua halaman A4 untuk manajemen, berisi ketersediaan per cabang, gangguan terlama, link terpadat, alert, proteksi, dan cadangan. Ringkasan hariannya disimpan bertahun-tahun.
- **Ketersediaan lebih benar**: saat sepertiga perangkat atau lebih tidak menjawab bersamaan, yang terputus adalah NODE sendiri. Waktu itu tidak lagi dihitung sebagai gangguan cabang di Monthly report, SLA Compliance, dan laporan ketersediaan. Lamanya ditulis di laporan.
- **Tiket otomatis**: alert kritis yang bertahan 10 menit bisa membuka tiket lewat webhook. Bawaannya mati.
- **Daya PoE** per switch di Interfaces > Unused ports, dan alert bila terpakai di atas 85 %.
- **Restore cadangan versi lama**: cadangan dari versi NODE sebelumnya bisa dimuat; kolom yang belum ada di versi itu memakai nilai bawaan. Pesan galat restore tidak lagi mengutip isi baris.
- **Perbaikan**: header `Authorization` webhook tiket dikirim dalam bentuk terenkripsi sehingga selalu ditolak; teks halaman Backup salah menyebut kunci enkripsi ikut di dalam cadangan.

## 2.7.0

- **Merek terlihat**: tiap perangkat di Topology memakai kartu dengan warna dan nama merek, model, dan titik status. Jumlah perangkat per merek tertulis di bawah gambar tiap cabang.
- **Cetak Topology**: tombol **Print** membuat dokumen A4 atau A3 dengan logo dan nama perusahaan, nomor dokumen, revisi, legenda, tabel koneksi (port, VLAN, IP), dan daftar perangkat. Semua cabang sekaligus memakai halaman depan. Satu cabang juga bisa disimpan sebagai gambar PNG.
- **Find a Device** (Network): ketik IP, MAC, atau nama komputer untuk melihat switch, port, VLAN, pembuat kartu jaringan, dan jalurnya sampai firewall dan ISP.
- **Riwayat port** (Interfaces > Changes): perubahan VLAN, kecepatan, IP, agregat, perangkat, dan tetangga dicatat selama setahun. Perubahan pada uplink membuka alert; matikan lewat pengaturan `port_change_alerts`.
- **Port menganggur** (Interfaces > Unused ports): port fisik per switch yang tidak dipakai selama 7 sampai 180 hari, bisa diunduh sebagai CSV.
- **Komputer tanpa agent** (Endpoint Protection > In the network, no agent): perangkat yang terlihat di jaringan tetapi tidak dilaporkan Vision One, dicocokkan lewat MAC, IP, dan nama.
- **Koneksi tanpa port**: tombol di Topology mengumpulkan link yang portnya belum diketahui; port dipilih dari daftar.
- **SNMPv3**: Credentials menunjukkan login yang belum terenkripsi, jumlah perangkat yang memakainya, dan langkah pindah untuk HPE Comware, Aruba AOS-CX, dan Palo Alto.

## 2.6.1

- **VLAN dan IP port**: bila kosong, halaman perangkat, Interfaces, dan Topology menuliskan sebabnya. Data yang di-restore dari server lain bisa dibuka dengan **Open with the old key** (`SECRET_KEY` server asal, dipakai sekali, tidak disimpan) atau login SNMP diisi ulang lewat **Enter again**. Tombol **Read all ports** membaca semua perangkat sekaligus dan menyebut perangkat yang gagal beserta alasannya. Halaman Interfaces punya kolom IP / VLAN.
- **Perbaikan**: perangkat yang tidak menjawab SNMP tidak lagi kehilangan VLAN dan IP yang sudah pernah terbaca.
- **Topology** digambar ulang: kabel melengkung, kartu lebih lapang, tanpa pita abu-abu, perangkat mati terlihat dari warna kartunya, jenis port tertulis di ujung kabel (`trunk`, `V20`, `L3`). Panel samping tidak lagi menutupi gambar. Free Graph memakai urutan lapisan yang sama dan memberi kotak per cabang.
- **Vision One**: tombol **Connect Vision One** di Endpoint Protection, pilihan region, dan langkah membuat kuncinya. **Test** memeriksa izin endpoint dan alert satu per satu.

## 2.6.0

- **Port sampai ke VLAN dan IP**: NODE membaca mode port (access, trunk, routed, agregat), VLAN access, native, VLAN yang diizinkan, IP, dan anggota agregat lewat SNMP dan dari backup konfigurasi terakhir. Tampil di halaman perangkat, Interfaces, dan Topology. Tombol **Read ports** membaca ulang saat itu juga; otomatis tiap jam.
- **Topology per lapisan**: Internet & WAN, Firewall & edge, Core, Distribution, Access, Endpoint. Nama port tertulis di kedua ujung link; klik link untuk membandingkan kedua port (VLAN native, daftar VLAN, kecepatan, duplex) dan melihat yang tidak cocok. Di Free Graph nama tidak lagi bertumpuk; perbesar untuk melihat semuanya.
- **Daily Checks** menggantikan tab Duty Roster: 11 cek diisi NODE sendiri (link, perangkat, alert, backup, aplikasi, sertifikat, server, proteksi komputer, integrasi, log, backup database), sisanya dicentang petugas. Siapa, kapan, dan angkanya tersimpan per shift. Pengaturan pola shift pindah ke tombol **Shift setup**.
- **Trend Micro**: sumber data baru Vision One dan Apex Central. Tab **Security > Endpoint Protection** menampilkan komputer yang terlindungi, tanpa agent, tidak melapor, kedaluwarsa, dan alert yang terbuka. Alert baru masuk ke Event Logs, jadi bisa dipakai Detection Rules. Hanya membaca.
- **Tampilan**: tinggi tombol dan kolom isian seragam (34 dan 28 piksel, lebih besar di ponsel), warna status satu set untuk semua halaman, teks yang bertumpuk di Detection Rules diperbaiki, Threat Analyst mengikuti gaya halaman lain, grafik ancaman dipecah per tingkat bahaya, layar TV selalu gelap dan mengikuti ukuran layar.
- **Data kosong** ditulis "No data" atau "Not known", bukan nol atau kosong.
- **Perubahan peran**: menu `duty` di peran menjadi `checks`; peran yang punya SOC atau Event Logs mendapat `epp`.

## 2.5.0

- **Menu baru**: tiga kelompok (Monitor, Operate, Manage) dan 11 menu; semua halaman menjadi tab di menunya. Handover, Duty Roster, dan Personnel kini punya menu **Shift**. SOC dan SIEM menjadi satu menu **Security**. Enter di pencarian menu langsung membuka halaman yang cocok.
- **Keamanan**: batas site berlaku di seluruh SOC, SIEM, CMDB, IPAM trace, dan ChatOps; menu peran diperiksa di server; kode 2FA sekali pakai; admin terakhir terlindungi; login SSO memeriksa nonce dan klaim serta terikat ke `iss|sub`; EDL menolak rentang terlalu lebar dan alamat perangkat sendiri; aplikasi berjalan sebagai pengguna biasa di kontainer.
- **Perbaikan**: restore dan backup data besar tidak lagi terhenti batas 30 detik; Poll now, compliance, dan drift tidak lagi galat; jawaban HTML Panorama yang sibuk dicoba ulang lagi; perangkat yang diganti bisa di-Reset host key.
- **Kecepatan**: dashboard SOC dan ringkasan SIEM dibaca dalam satu kali pindai dan disimpan sementara; berkas tampilan dikompresi; terminal dan modul SOC dimuat saat dibuka.
- **Perubahan perilaku**: uji kredensial oleh operator hanya ke perangkat terdaftar di site-nya; cek aplikasi ke loopback server NODE ditolak; analisis AI SOC butuh operator; tampilan Grouped SIEM mencakup paling banyak 300.000 event terbaru; angka SOC boleh tertinggal sebentar karena disimpan sementara.

- **Desain baru**: Dashboard dibuka dengan ringkasan (kondisi, yang perlu perhatian, petugas, cabang); Alerts berupa daftar dan detail; Devices punya panel samping; filter satu baris yang langsung bekerja; Network punya tabel cabang dengan link internetnya; Security memakai gaya yang sama dengan halaman lain (mode TV tidak berubah); Configuration menampilkan yang bermasalah di atas; Handover terisi alert yang masih terbuka dan bisa dikonfirmasi sudah dibaca. Empat widget yang berulang (KPI, Host availability, Problems by severity, Problems) dilepas dari dua dashboard bawaan; susunan lama tersimpan di pengaturan `dash_before_v27`.
- **Sesi**: logout tetap berlaku setelah restart. Terminal dan desktop yang terbuka terputus dalam 15 detik bila akunnya dinonaktifkan, logout, ganti password, atau kehilangan haknya.
- **Discovery**: operator hanya bisa memakai kredensial SNMP di jaringan yang terdaftar di IPAM.
- **Masa simpan log Panorama** bisa diatur sendiri (`siem_panorama_days`, bawaan 0 = sama dengan log lain).
- **Ringkasan log harian** (tabel `log_daily`): jumlah log per hari dan per cabang tetap ada setelah log mentah dihapus, bawaan 3 tahun (`log_summary_days`, 0 = selamanya). Log mentah baru dihapus setelah diringkas. Ada tiga laporan baru di Reports dan API `GET /api/v1/security/daily`.
- **HTTPS** tersedia sebagai profil compose, juga untuk akses lewat IP. Tombol Salin kini berfungsi saat NODE dibuka lewat `http://IP`.

## 2.4.0

- **Panorama API**: tes koneksi tidak lagi gagal bila akun API hanya boleh membaca log (tanpa hak perintah operasional); jawaban HTML dari Panorama yang sedang sibuk dicoba ulang 3x dan pesan galat menyebut isi jawabannya.
- **Interfaces**: nama device di daftar port dan di grafik kini tautan ke halaman device. Bandwidth komitmen dihitung **per arah** (500 Mbps = 500 upload dan 500 download, tidak dijumlahkan); tertulis di form dan grafik.
- **Login per akun**: login SSH dan RDP tersimpan terikat ke akun pemiliknya (tabel `user_creds`), bukan ke role dan tidak dibagi. Terminal memakai login milik akun itu atau meminta ketikan baru; kredensial sistem di perangkat hanya untuk monitoring dan backup. Menu **My logins** ada di halaman SSH dan Remote desktop.
- **Bookmark SSH dan RDP** per akun (tabel `bookmarks`).
- **Batas site/grup**: IPAM (VLAN, subnet, alamat, masalah), daftar site di Overview, personel, sesi desktop, dan putus Wi-Fi kini ikut batas site untuk peran satu-site.
- **Clients**: tombol Ping, SSH ke switch yang melihat klien, dan Disconnect untuk klien Wi-Fi (lewat vSZ).
- **SIEM**: tampilan **Grouped** (event dengan teks serupa, angka diabaikan, digabung dengan jumlah), detail event dengan Open device / Register source / **Create alert rule**.
- **CMDB**: tarik serial, model, versi software, dan lokasi lewat SNMP (ENTITY-MIB, dan MIB Palo Alto); tombol Pull from SNMP dan jalan otomatis sehari sekali. Hanya kolom kosong yang diisi, versi software selalu mengikuti perangkat.
- **Tampilan seperti ITOC Dashboard**: font Plus Jakarta Sans (judul), Inter (teks) dan IBM Plex Mono (kode) disimpan lokal; ukuran huruf ikut lebar layar (`--fs`, lebih besar di layar lebar/4K, sedikit lebih kecil di ponsel kecil); palet, kartu, bayangan, dan sidebar navy tetap gelap di tema terang maupun gelap. Logo memakai lockup NODE.
- **Widget Site map** meniru peta ITOC Dashboard: tile OpenStreetMap, titik berukuran sesuai jumlah device dan berwarna sesuai ketersediaan (cincin merah bila ada yang mati), legenda, dan Ctrl + scroll untuk zoom. Tile meminta Referer (`referrerPolicy: origin`; sebelumnya "Access blocked" karena Referrer-Policy `same-origin`). Bila tile gagal dimuat, garis pantai lokal (`static/id-map.json`) dipakai sebagai cadangan.
- **Reports**: Print/PDF kini dokumen sendiri (judul, periode, header tabel berulang tiap halaman, nomor halaman, A4 landscape bila kolom banyak).

## 2.3.2 (security)

- **Enkripsi data sensitif**: isi snapshot konfigurasi perangkat dan rahasia channel notifikasi (password SMTP, Authorization webhook) kini terenkripsi di database; data lama dienkripsi otomatis saat start. Channel tidak lagi mengirim balik rahasianya ke UI.
- **Backup** tidak lagi memuat `secret.key`, berkas dibuat 0600, dan zip yang mengembang tak wajar ditolak saat restore. Simpan `SECRET_KEY` terpisah.
- **Batas site**: peran satu-site tidak lagi bisa membuka perangkat, metrik, snapshot/diff konfigurasi, interfaces, terminal, atau remote tools di site lain. Hasil job push hanya untuk operator.
- **Token `agent`**: cakupan baru yang hanya boleh `/agent/report` dan `/siem/ingest`. Token `write` lama tetap berlaku, tetapi buat ulang token agen sebagai `agent`.
- **Pemeriksaan ulang**: batas site juga untuk ack/resolve/tiket alert, alert massal, insights, cek aplikasi, watch server dan edit CMDB; nama host tidak boleh diawali `-` (menutup injeksi opsi ke ping/traceroute/snmp); ekspor CSV menetralkan sel berawalan `=`/`+`/`-`/`@`; nama file `.rdp` dibersihkan; webhook hanya http(s).
- **Sisa demo dibersihkan**: perangkat simulasi yang tertinggal dihapus satu kali saat start (perangkat asli tidak tersentuh), teks panduan demo dibuang.
- Mengganti password mengakhiri sesi lama; header CSP, `X-Frame-Options`, `nosniff`; `/api/docs` mati kecuali `ENABLE_API_DOCS=true`; `web_url` hanya http(s); peringatan jika `SECRET_KEY` kurang dari 32 karakter.

## 2.3.1

- **Panorama API** menarik log tanpa batas 1000: halaman demi halaman (5000 per halaman) maju dari kursor, mulai tanggal 1 bulan ini pada tarikan pertama, dan lanjut tiap ±20 detik selama masih ada antrean. Waktu event memakai waktu log asli (zona waktu bisa diatur di form), dan log lama tidak memicu alert. Event Panorama hasil tarikan versi lama (waktu salah, terpotong) diganti sekali.
- **Widget Problems** berupa daftar: judul membungkus baris, host, waktu dan kode di bawahnya.
- **Overview**: perangkat berstatus warn kini dihitung Degraded (sebelumnya Unknown).
- **Security**: kartu angka, sumber tersibuk, event dan chip filter bisa diklik; detail event dengan filter cepat; rentang 30 hari; grafik per menit untuk rentang pendek.
- **Insights**: 14 jenis baru (lonjakan event kritis, login gagal, perubahan konfigurasi Panorama, sumber log tak terdaftar, ancaman teratas, link penuh/diam/error, packet loss, lokasi mati, klien turun, AP offline, alert kritis tak diakui, konfigurasi sering berubah). Analisis alert packet loss, dan tiap analisis memuat alert lain di lokasi yang sama serta event log 30 menit terakhir.

## 2.3.0

- **Badge "Live"** tanpa jam. Widget "Clients online" hanya menampilkan angka, tanpa grafik.
- **Geser widget** dengan seret dan lepas di mode Edit dashboard (tombol panah tetap ada untuk layar sentuh).
- **Perintah SSH/Telnet tercatat**: tiap baris yang diketik di terminal NODE masuk Audit log (`terminal.command`, dengan nama perangkat dan pengguna). Jawaban untuk prompt password dan login tidak dicatat. Perubahan lewat Configure dan perintah massal sudah tercatat sejak sebelumnya. Catatan: yang tercatat adalah yang diketik, bukan hasil perubahan di perangkat.
- **Data sources** (Admin): akun API Panorama atau firewall menarik log system, config (siapa mengubah apa) dan threat ke Security events tanpa syslog; tombol Test dan Run now; kredensial terenkripsi. Syslog tetap lebih baik untuk log traffic yang besar. **Ruckus SmartZone (vSZ)**: access point dan klien Wi-Fi lewat REST API (cara yang sama dengan ITOC Dashboard), halaman Monitor, Wi-Fi, dan tombol Disconnect untuk memutus klien dari AP.
- **Lokasi dari ITOC Dashboard**: koordinat, kode lokasi dan nama lain (kode AP) disalin untuk lokasi yang datanya lengkap; kolom baru Site code, Latitude, Longitude dan Other names di Sites. Sensor & Kapasitas tidak disalin karena kolom kapasitasnya kosong di Dashboard.
- **Widget Site map**: peta lokasi (Leaflet, ubin OpenStreetMap, perlu internet di browser), hijau/kuning/merah menurut perangkat mati dan alert terbuka, klik membuka daftar perangkat lokasi itu. Ada di dashboard All sites.
- **Backup konfigurasi terjadwal** (tiap 24 jam, sudah ada) kini punya aksi massal "Set SSH credential" dan "Set OS profile" di Devices, dan profil OS terisi otomatis menurut vendor (Palo Alto) dan peran core (HPE Comware). Perangkat tanpa kredensial SSH dilewati sampai kredensialnya diisi.

## 2.2.0

- **Klien per lokasi**: jumlah PC, ponsel, kamera dan printer yang tersambung ke jaringan tiap lokasi, dihitung dari tabel ARP core switch atau router lewat SNMP (satu MAC dihitung sekali, online 15 menit setelah terlihat terakhir; perangkat terdaftar dan gateway tidak dihitung). Halaman Monitor, Clients, widget "Clients online" dan "Clients per site", kolom Clients di tabel Sites, riwayat tiap 5 menit, laporan "Clients online per site". Core switch diberi kredensial SNMP lewat aksi massal baru "Set SNMP credential" di Devices.
- **Data lebih langsung**: port yang ditandai dibaca tiap 15 detik (bukan 60), polling perangkat tiap 30 detik, widget dashboard memuat ulang tiap 15 detik dengan penanda "Live"; grafik 1 jam memakai resolusi 15 detik.
- **Grafik tidak lagi gepeng**: digambar sesuai lebar kotaknya, huruf seragam 11px, di semua halaman.
- **Widget dashboard bisa diklik**: kotak status membuka daftar perangkat/alert yang sudah terfilter, judul widget membuka halamannya, baris masalah membuka alert, nama personel membuka Personnel, kartu bandwidth membuka grafik penuh. Tanpa scroll samping di Overview.
- **All sites** sekarang memuat On duty, Escalation, Clients dan ringkasan bandwidth.
- **Monitor** punya penjelasan di tiap tab; form Add check, relasi CMDB dan jendela pemeliharaan memakai kotak ketik dan filter, bukan pilihan tetap.
- **Access, Reference**: perintah dan contoh konfigurasi (SNMP, syslog, NetFlow, NTP) untuk Palo Alto, Cisco, HPE Comware, Aruba CX, Huawei, MikroTik, Fortinet, Linux dan Windows, bisa dicari dan disalin, mengikuti merek perangkat yang dipilih. **Access, Utilities**: kalkulator IP (subnet, mask, pecah subnet, cek alamat), pembuat kata sandi, bandwidth dan waktu transfer, daftar port.

## 2.1.0

- **Dashboard yang bisa disusun sendiri** (menu Overview, gaya Zabbix): widget Problems, Host availability, Problems by severity, Devices online, Local time, Interface graph, Bandwidth of the site, Bandwidth of all flagged ports, Sites, On duty, Escalation, What needs attention, Latest events, Devices by type, Highest CPU, Busiest interfaces, Interfaces with errors. Edit dashboard: tambah, hapus, geser, atur lebar dan tinggi, judul, lokasi tetap atau ikut header, interface yang digrafikkan; dashboard baru atau salinan. Bawaan: "Site overview" untuk satu lokasi dan "All sites" untuk ringkasan.
- **Grafik bandwidth**: masuk dan keluar dalam satu grafik, sumbu dalam Mbps/Gbps, garis putus-putus untuk bandwidth komitmen, teks statistik yang jelas (In, Out, Peak, Committed, Used now).
- **Bandwidth komitmen per port**: saat menandai port, isi keterangan dan bandwidth (misal Astinet 500, JLM 100, Lintasarta 250 Mbit/s). Persentase, peringatan pemakaian tinggi, tabel, grafik, dan laporan dihitung terhadap angka itu, bukan kecepatan port. Tombol Edit di kartu Interfaces.
- **Bertugas dan eskalasi**: HO menampilkan tim shift yang sedang bertugas lengkap dengan nama; lokasi lain menampilkan personel EOS di lokasi itu (kolom baru Site pada personel, diisi otomatis dari teks cabang, bisa diubah). Widget eskalasi berisi Lead ITOC dan IT Care.
- Kartu "Traffic, last 24 hours" hanya ada di All sites; kartu "Resources now" diganti widget "Highest CPU" yang jelas maksudnya.

## 2.0.0

- **SSH**: sesi terminal tertutup sendiri setelah sekitar 0,4 detik tanpa output (paramiko mengirim timeout dengan pesan kosong dan jembatan membacanya sebagai kanal tertutup), jadi yang tampak hanya kursor berkedip. Diperbaiki; sesi diuji ke server SSH uji dan tetap terbuka. Pesan "Connecting to ..." tampil selama menyambung.
- **Port ISP semua Palo Alto**: ethernet1/1 dan 1/2 setiap firewall Palo Alto ditandai otomatis (keterangan "ISP (default port)" bila deskripsi kosong), selain port yang deskripsinya berbunyi uplink. Pilihan Anda sesudahnya tidak ditimpa.
- **Overview per lokasi**: grafik bandwidth port yang ditandai (masuk dan keluar, mengikuti rentang waktu di header) untuk lokasi yang dipilih; semua daftar (peringatan, insight, event, interface) hanya berisi lokasi itu. "All sites (summary)" menampilkan total bandwidth semua port dan tabel ringkas per lokasi (perangkat, mati, alert, bandwidth sekarang, pemakaian puncak); klik baris untuk membuka lokasi.
- **Tampilan awal**: lokasi head office (HO-PMT); pilihan terakhir diingat.
- **Topology SD-WAN**: semua firewall Palo Alto terhubung ke Panorama di HO (akar topologi); di tiap lokasi ISP dan core terhubung ke firewall (link logis, ditambahkan otomatis; link LLDP asli tetap dipakai dan tidak dihapus oleh discovery).
- **Data demo dihapus seluruhnya**: simulator (`sim.py`), perangkat simulasi, tombol dan menu Demo di Admin, `DEMO_DATA`, data demo IPAM dan personel. Nama organisasi bawaan "My Organization" dikosongkan.

## 1.9.0

- **Interface yang dipantau**: tiap port bisa ditandai (kolom Interfaces di halaman perangkat, centang lalu Flag, dengan keterangan fungsi seperti ISP Astinet atau B2B). Riwayat trafik hanya disimpan untuk port yang ditandai, sehingga database tidak penuh oleh ratusan sub-interface. Port fisik yang sedang aktif dan deskripsinya terdengar seperti uplink (Internet, Astinet, Lintasarta, JLM, SDWAN, B2B, uplink, trunk, core) ditandai otomatis satu kali; 27 port ditandai saat pertama jalan.
- **Grafik per interface**: masuk, keluar, pemakaian, rata-rata, puncak, persentil 95, dan jumlah data yang berpindah; rentang 1 jam sampai 30 hari.
- **Monitor, Interfaces**: semua port yang ditandai di semua lokasi dengan angka kini dan P95 sesuai rentang waktu di header; laporan baru "Bandwidth per flagged interface" (CSV).
- **Hapus lokasi** kini berfungsi untuk semua lokasi, termasuk yang hanya ada karena perangkatnya: lokasi kosong langsung terhapus, selain itu pilih pindahkan isinya ke lokasi lain atau hapus beserta isinya.
- **Cari sambil mengetik** di SSH, Desktop dan Tools: ketik nama, IP atau lokasi; daftar menyempit; di Tools teks yang bukan perangkat dipakai sebagai host. Daftar centang perintah multi-perangkat punya kolom filter.
- **Topology** tanpa link LLDP: perangkat dikelompokkan dalam kotak per lokasi (ISP, firewall, core di depan) menggantikan satu baris panjang.

## 1.8.0

- **Data**: semua perangkat lama dihapus. Diimpor dari export Zabbix: 50 ISP, 23 NGFW Palo Alto (komunitas SNMP NMS-PMT disimpan sebagai kredensial terenkripsi), dan 28 Core (gateway subnet "Network & Ap" tiap lokasi). `tools/import_zabbix_yaml.py`. Impor CSV perangkat kini punya kolom `tags` dan `snmp`.
- **SSH tanpa kredensial tersimpan**: tetap bisa, pengguna mengetik username dan password untuk sesi itu saja; dikirim sekali, tidak disimpan.
- **Personel**: tombol ubah dan tambah berfungsi lagi (bug sejak 1.4.0: pengikat klik hilang). Grup "Other" dihapus; dua akun bersama dipindah ke EOS dan ITOC.
- **IPAM**: panel filter (wilayah, lokasi, tujuan, pemakaian), daftar dikelompokkan per lokasi yang bisa dibuka dan ditutup, baris pendek, Delete pindah ke form Edit. Sama untuk tab VLAN dan IP.
- **Tampilan**: menu samping muat tanpa scroll (judul grup hilang di jendela pendek, ikon saja di jendela sangat pendek); tabel tanpa scroll samping (kolom kurang penting hilang lebih dulu); panel filter rapi; tombol segmen tidak patah baris.
- File statis kini selalu divalidasi ulang oleh browser, sehingga pembaruan tampil tanpa menghapus cache.

## 1.7.0

- **Sites (branches)**: menu baru Sites di grup Assets. Tiap lokasi punya wilayah, segmen jaringan, alamat, kontak; daftar per wilayah dengan jumlah perangkat, perangkat mati, alert, subnet dan VLAN; detail lokasi, filter, ubah nama (ikut mengubah perangkat, subnet, VLAN), pemeliharaan per lokasi. Filter Wilayah di Devices.
- **Impor**: jenis baru Sites, CMDB fields dan CMDB relations di halaman Import; perangkat tanpa IP menjadi catatan aset (tidak dipantau); kolom serial, location, owner. Halaman Import kini membuka jenis yang dipilih dari tautan (`?kind=`).
- **Data awal** dari List Asset Network Device.xlsx lewat `tools/import_assets_xlsx.py`: 33 lokasi, 437 VLAN, 423 subnet, 180 perangkat.
- Dialog input sendiri menggantikan `prompt()` browser (tidak jalan di browser tertanam dan sebagian ponsel).
- Perbaikan: jendela dialog melebihi lebar layar ponsel.

## 1.6.0

- **Daftar gaya Zabbix** untuk Devices, Alerts dan CMDB: panel filter yang bisa dilipat (Apply/Reset, tombol segmen Any/Enabled/...), kotak centang per baris dan "pilih semua", bilah aksi massal: aktifkan/nonaktifkan, ganti lokasi, tambah/hapus tag, pemeliharaan, hapus (perangkat); acknowledge/resolve (alert); ubah kolom CMDB sekaligus. Semua perubahan massal tercatat di audit.
- **Maintenance window**: tab baru di Alerts. Selama jendela berjalan tidak ada alert baru untuk perangkat atau lokasinya. Aksi massal "Maintenance..." dari daftar perangkat.
- **Peta layanan** (CMDB, Map): layanan, perangkat penyusun, dan ketergantungannya, garis merah bila tujuan mati.
- **Overview**: status interface, interface tersibuk, interface dengan error, event terbaru, jumlah perangkat dalam pemeliharaan.
- **Rentang waktu global** di header untuk Security dan Traffic.
- **Sidebar dikelompokkan**: Operations, Assets, Tools, System.
- **SIEM**: hitungan kecocokan aturan ditulis sekali per batch (tahan banjir log); alert bila volume log satu perangkat melonjak.
- Perbaikan: tombol Add service di CMDB (1.5.0) gagal karena fungsi penyimpan hilang; kini jalan dan dijaga tes.

## 1.5.0

- **Kode error**: setiap alert pada perangkat terdaftar mendapat kode otomatis `<TIPE>-<MASALAH>-<NOMOR>`, misalnya `NET-DWN-00042`, `PC-SVC-00004`, `CCTV-APP-00011`. Tampil di kartu alert, email/webhook, dan laporan alert.
- **CMDB**: pemilik, lokasi/rak, serial, asset tag, pemasok, tanggal beli, garansi, siklus hidup, kritikalitas, lingkungan; relasi antar perangkat (bergantung pada, berjalan di, terhubung ke) dengan analisis dampak; layanan bisnis dengan status kesehatan; alert garansi; impor CSV `cmdb` dan `cilinks`; laporan CMDB dan garansi.
- **Keamanan (SIEM)**: penerima syslog (UDP/TCP 514) dan SNMP trap v1/v2c (UDP 162), endpoint `/api/siem/ingest`, 12 aturan bawaan (brute force, interface down/flapping, perubahan konfigurasi, restart, severity kritis, firewall deny, kerusakan hardware), aturan ambang "N kali dalam T detik", uji aturan terhadap 24 jam terakhir, pencarian teks/regex, ekspor CSV, sumber tak terdaftar, retensi.
- **Traffic**: NetFlow v5, v9 dan IPFIX (UDP 2055 dan 4739): top talker, aplikasi, percakapan, protokol, interface; deteksi lonjakan trafik dan port scan.
- **Monitor aplikasi**: cek HTTP (status/kata kunci), TCP, DNS, masa berlaku sertifikat TLS, dengan riwayat, ketersediaan 24 jam dan alert.
- **Monitor server**: agen (`static/agent/node_agent.py`, Linux dan Windows) melaporkan CPU, memori, swap, disk, jaringan, proses teratas dan layanan yang dipantau; alert CPU, memori, disk, layanan mati dan agen diam.
- Menu baru: CMDB, Monitor, Keamanan. Port baru di docker-compose: 514, 162, 2055, 4739.

## 1.4.0

- Aplikasi sekarang bernama **NODE** (logo, ikon, favicon, manifest, judul tab, email notifikasi).
- Warna merek biru dan navy menggantikan teal.
- Halaman Personel mengikuti ITOC Dashboard: tab grup, Lead & Supervisor, On Duty, jadwal shift sebulan, kartu per tim.
- Tata letak responsif: ponsel, tablet, desktop.

## 1.3.0 (2026-11-08)

### Added
- **Reports** (menu Reports). Pick a report, a period (today, 7 or 30 days, this month, last month, custom), site, device type and shift; view it, download it as CSV (opens in Excel) or print / save as PDF. Reports: summary for the period, availability per device (also per shift), outage log with minutes of downtime, alerts with team, shift and ticket, device inventory, IP address register, IPAM utilization, configuration backup status, active insights, personnel, roster, and the audit log (admin only).
- **Import** (Reports > Import). CSV upload or paste for devices, subnets, VLANs, IP records and personnel. Download a template, check first (every bad row is listed with its line), then import. Importing the same file again updates rows instead of duplicating them. Comma and semicolon files both work.
- **Backup** (Reports > Backup). Every table plus the encryption key file in one zip; runs by itself every 24 hours and keeps the newest 14 (both are settings); also on demand, upload, download, delete. Restore replaces the data after taking a safety backup first and asks you to type RESTORE. Tested: backup, change, restore, change gone.
- **Ticket reference on alerts.** Each alert can carry the ticket number from your ticketing tool (button Ticket on the alert). It shows on the alert and in the alerts report.
- **Loading feedback.** A spinner in the page while it loads, and a thin moving bar at the top edge whenever any request takes longer than a moment; spinners also on Backup, Restore, Import and report buttons.
- Personnel gained the ticketing name (`sys_name`) and "leave out of rankings" fields, and people whose unit has no group show under Other.

### Changed
- **Demo data removed and off by default** (`DEMO_DATA=false`): simulated devices, demo credentials, demo subnets and VLANs, demo people. Real records were kept, including the addresses found by your scans.
- **Personnel replaced with the 58 records from ITOC Dashboard production** (units, jobs, teams, branches, coordinators, shared account), imported through the new CSV import. Shifts, teams, rotation pattern and time zone already matched the Dashboard.

## 1.2.0 (2026-11-08)

### Added
- **Personnel** (Alerts > Personnel), adopted from ITOC Dashboard: people with unit, job, team, branch, phone, coordinator and shared-account flags, shown in groups of three kinds (shift rotation with teams, office hours, per branch). Groups are data: admins edit them in the page (Edit groups), anyone with the operator level edits people. The On duty tab now lists members from this table.
- **Custom roles** (Admin > Roles), same idea as the Dashboard's role: a permission level (viewer, operator, admin), the menus the role may open, and a scope (all sites, or only the site on the user). Users pick a role; the role's level is what the server enforces. Seeded roles: Super Admin, ITOC Coordinator, ITOC Shift, Management, Branch (own site). Existing users keep working (their old role became a role of the same name).
- **Dashboard feed**: `GET /api/v1/dashboard/feed?site=` is one read-only call with what ITOC Dashboard can show: totals and availability per category, site and shift, down devices, alerts opened per team and shift, top insights, IPAM usage and unregistered hosts, devices without a recent backup, who is on duty, and personnel counts. See `docs/INTEGRASI.md`.
- Cameras and IoT devices get their own web page as the Web button when added without a URL.

### Changed
- The team code field moved from the user to the person (Personnel). The users table column stays but is unused.
- Roles limited to one site now filter the Overview, Devices, Topology and Alerts lists on the server. Other endpoints (for example a device opened by ID) are not site-filtered yet, and menus only hide pages in the interface.

## 1.1.0 (2026-11-08)

### Added
- **Device classes.** Every device has a type: Network, PC & Server, CCTV, IoT or Other, each with its own roles (camera, NVR, PC, server, sensor, gateway, controller). The Devices page filters by type, the Overview shows up/down per type, and the topology has icons for the new roles.
- **Alive check port.** PCs, cameras and IoT boards often drop ping. A device with a check port (default 3389 for PCs, 554 for CCTV, 1883 for IoT) counts as up when that port answers, even if ping fails. No SNMP is needed for these devices.
- **IPAM** (menu IPAM). Subnets with VLAN, gateway, site and purpose; address map per subnet with the first free address; IP records (used, reserved, discovered); VLAN list; a Problems tab for duplicate IPs, live hosts not in the inventory, addresses outside every subnet, and VLAN mismatches. Devices count as used addresses automatically.
- **Auto discovery** (menu Discovery). Scan a CIDR, a range (`10.1.2.10-50`), every subnet of a VLAN, or every IPAM subnet. Hosts are found by ping and by open services (RDP, SMB, RTSP, Hikvision/Dahua ports, MQTT, Modbus, SSH, HTTP). The type is guessed from the services, hostname and MAC vendor, SNMP is tried when credentials are given, and unknown live addresses are recorded in IPAM as "discovered". One click adds a device.
- **Remote Desktop in the browser.** RDP and VNC through guacd (Apache Guacamole), ported from NODE: tabs that survive page changes, clipboard both ways, Ctrl+Alt+Del, full screen, quality presets, keyboard layouts, live resize, sharp text on scaled displays. Credentials are typed per connection and never stored. The downloadable `.rdp` file now carries clipboard, resolution, CredSSP and reconnect options and uses the device's RDP port.
- **Team & Shift** (menu Team & Shift). Shifts by start hour, teams with a rotation offset and one repeating pattern. The defaults are the same as ITOC Dashboard (itoc-engine): P 08:00, S 15:00, M 22:00, four teams, pattern `PPSSMMOO`, anchor 2026-10-01, step 2, UTC+7. The Overview shows who is on duty, each alert records the team and shift on duty when it opened, and users can be assigned to a team.
- **Audit of every change.** Device, subnet, VLAN, IP, roster, user and settings changes now log old and new values. A catch-all records any other successful change (POST, PUT, PATCH, DELETE) so none is missed. Scans, remote desktop sessions and RDP file downloads are logged too.
- Demo network grew from 32 to 63 devices: 16 cameras, 2 NVR/servers, PCs and IoT gateways, with VLANs 10/20/30/40 and 37 subnets in IPAM.

### Changed
- **Simpler menu.** 13 menu entries became 7: Overview, Devices, Alerts, IPAM, Access, Configure, Admin. Related pages are now tabs under one entry: Devices (list, Topology, Discovery), Alerts (alerts, Insights, On duty), Access (SSH, Desktop, Tools). Old links such as `#/topology` still work. Mobile bottom bar: Overview, Devices, Alerts, IPAM, More.
- Discovery scan needs the operator role (was admin). The old `cidr` field still works.
- Demo data made by 1.0.0 is rebuilt once on first start of 1.1.0 (simulated devices only; real devices are never touched).

### Not done
- Discovery does not read MAC addresses outside the NODE host's own network segment, and in Docker Desktop only the container network is visible. Use the Linux host-network option or an agent on the target segment for real LAN scans.
- PC/CCTV/IoT devices have no CPU or memory metrics (no SNMP agent); they report up/down and latency.
- Not ported from NODE: SFTP, nmap/packet capture/speedtest, TOTP MFA, CSV import/export, WAN link sheet, IP plan matrix, ManageEngine ticket sync.

## 1.0.0
First release: NMS (ping, SNMP), topology (LLDP, CDP), web SSH and Telnet, remote tools, configuration backup and push, insight and analysis engine.
