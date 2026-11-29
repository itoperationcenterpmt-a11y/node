<p align="center"><img src="app/static/logo-full.svg" alt="NODE" height="72"></p>

# NODE

NODE adalah aplikasi pemantauan dan pengelolaan jaringan yang berjalan di server Anda sendiri. Satu aplikasi mengerjakan lima hal: memantau semua jenis perangkat aktif (jaringan, PC dan server, CCTV, IoT), membuka SSH, Telnet, RDP dan VNC dari browser, mengelola alamat IP (IPAM) dengan penemuan otomatis, menjalankan alat bantu jarak jauh, dan mengelola konfigurasi. Jadwal tim dan shift sama dengan ITOC Dashboard. Di atas keempatnya ada mesin Insight dan Analysis yang menjelaskan alert dan membaca pola jaringan.

Aplikasi ini ditulis dengan Python (FastAPI) dan PostgreSQL. Tidak ada langganan, tidak ada layanan cloud, dan semua data tinggal di database Anda. Rencana jangka pendeknya adalah menyatukan NODE ke ITOC Dashboard lewat API token (lihat `docs/INTEGRASI.md`).

## Jalankan dalam tiga langkah

Anda perlu Docker dan Docker Compose.

```bash
git clone <url-repo> node && cd node
cp .env.example .env
docker compose up -d --build
```

Buka `http://localhost:8989`. Akun pertama adalah `admin`. Kalau `ADMIN_PASSWORD` di `.env` dibiarkan kosong, kata sandinya dibuat acak dan dicetak sekali di log:

```bash
docker compose logs app | grep "First start"
```

Login pertama meminta kata sandi baru. Aplikasi mulai kosong. Isi data lewat Devices, IPAM, Discovery, atau Reports > Import (CSV).
## Yang baru di 1.1

Perangkat punya jenis (Jaringan, PC & Server, CCTV, IoT), IPAM dengan peta alamat dan VLAN, penemuan otomatis per rentang atau VLAN, Remote Desktop RDP/VNC di browser (lewat guacd), tim dan shift, dan catatan audit untuk setiap perubahan. Daftar lengkap ada di `CHANGELOG.md`.

## Yang ada di dalamnya

NMS memantau perangkat lewat ping dan SNMP v1, v2c, atau v3. Metrik yang diambil adalah CPU, memori, latensi, trafik dan utilisasi tiap port. Setiap perubahan status masuk ke daftar kejadian, dan alert dibuka setelah dua polling berturut-turut gagal supaya kedipan sesaat tidak berisik.

Topologi dibuat otomatis dari tabel LLDP dan CDP. Perangkat yang dikenal disambungkan satu sama lain, perangkat yang tidak dikenal ditampilkan sebagai tetangga tak terkelola. Tata letak dihitung otomatis dan bisa digeser, di-zoom, dan disusun ulang.

SSH dan Telnet berjalan sebagai terminal di browser. Remote juga menyediakan ping, traceroute, cek port TCP, DNS, SNMP get dan walk, unduh berkas RDP, dan perintah baca-saja ke banyak perangkat sekaligus.

Configure menyimpan backup konfigurasi, membandingkan dua versi, mengirim template perintah dengan pratinjau dan konfirmasi, dan memeriksa kepatuhan terhadap aturan regex.

Insight dan Analysis adalah bagian yang paling kami andalkan. Setiap alert membawa dugaan penyebab, tingkat keyakinan, bukti, tindakan yang disarankan, dan dampaknya. Alert turunan dikelompokkan di bawah alert induknya. Di luar alert, mesin ini mencari anomali, memprakirakan kapan sebuah link penuh, dan menandai perangkat yang menjadi titik tunggal kegagalan. Detailnya ada di `docs/ARSITEKTUR.md`.

Tampilan responsif: menu samping di layar lebar, menu ikon di tablet, dan navigasi bawah di ponsel. Bahasa Inggris dan Indonesia, tema gelap dan terang.

## Dokumentasi

| Berkas | Isi |
| --- | --- |
| `CHANGELOG.md` | Semua perubahan per versi |
| `docs/INSTALL.md` | Instalasi, konfigurasi, produksi, pembaruan, dan pemecahan masalah |
| `docs/PANDUAN.md` | Cara memakai tiap menu |
| `docs/ARSITEKTUR.md` | Komponen, database, polling, topologi, dan mesin analisis |
| `docs/INTEGRASI.md` | API token, endpoint, webhook, dan rencana integrasi ITOC Dashboard |
| `docs/KEAMANAN.md` | Model keamanan, batasan, dan saran pengerasan |

Referensi API interaktif tersedia di `http://localhost:8989/api/docs` setelah aplikasi berjalan.

## Struktur proyek

```
app/            kode aplikasi (FastAPI)
  static/       antarmuka web, logo, xterm.js
  i18n/         teks analisis dalam bahasa Inggris dan Indonesia
tests/          uji unit untuk logika murni
docs/           dokumentasi
Dockerfile
docker-compose.yml
```

## Status

