# Instalasi

## Kebutuhan

Docker 24 atau lebih baru dengan Docker Compose v2. Satu server dengan 2 vCPU dan 2 GB RAM cukup untuk beberapa ratus perangkat. Server harus bisa menjangkau perangkat jaringan lewat ICMP, UDP 161 (SNMP), dan TCP 22 atau 23 (SSH, Telnet).

## Dengan Docker

```bash
cp .env.example .env
docker compose up -d --build
docker compose ps
```

Tunggu sampai kedua layanan berstatus `healthy`, biasanya sekitar 30 detik pada start pertama. Pada start pertama aplikasi membuat tabel, mengisi profil OS dan peta vendor, lalu menyiapkan akun admin. Aplikasi mulai kosong; tidak ada data demo.

Aplikasi mendengarkan di port 8989. Untuk memakai port lain di host, ubah `PORT` di `.env`; port di dalam kontainer tetap 8989.

## Konfigurasi

Hanya hal yang dibutuhkan untuk menyalakan aplikasi yang memakai variabel lingkungan. Semua pengaturan lain, seperti interval polling, ambang alert, dan jadwal backup, ada di menu Admin > Settings dan tersimpan di database.

| Variabel | Bawaan | Keterangan |
| --- | --- | --- |
| `PORT` | `8989` | Port di host |
| `DB_PASSWORD` | `node` | Kata sandi PostgreSQL. Ganti sebelum dipakai sungguhan |
| `ADMIN_USER` | `admin` | Nama akun admin pertama |
| `ADMIN_PASSWORD` | kosong | Kosong berarti dibuat acak dan dicetak di log |
| `SECRET_KEY` | kosong | Kunci enkripsi kredensial. Kosong berarti dibuat sekali dan disimpan di volume `/data` |
| `COOKIE_SECURE` | `false` | `true` bila diakses lewat HTTPS |
| `CORS_ORIGINS` | kosong | Asal yang boleh memanggil API dari browser |

ADMIN_USER dan ADMIN_PASSWORD hanya dipakai saat tabel pengguna masih kosong. Mengubahnya sesudah itu tidak berpengaruh.

## Membuka NODE dari komputer lain

Bawaannya NODE menerima koneksi di semua alamat server: buka `http://<IP server>:8989`. Bila tidak terbuka dari komputer lain:

1. Pastikan `BIND` di `.env` kosong atau `0.0.0.0`.
2. Izinkan port 8989 di firewall server. Di Windows, dari PowerShell sebagai administrator: `New-NetFirewallRule -DisplayName "NODE 8989" -Direction Inbound -Protocol TCP -LocalPort 8989 -Action Allow`
3. Beri server IP tetap, supaya alamatnya tidak berubah.

Untuk pemakaian sehari-hari oleh banyak orang, pakai HTTPS (lihat `KEAMANAN.md`).

## Pindah ke produksi

1. Ubah `DB_PASSWORD` dan `ADMIN_PASSWORD` di `.env`. Kalau database sudah terlanjur dibuat dengan kata sandi lama, hapus volume dengan `docker compose down -v` sebelum start ulang.
2. Isi `SECRET_KEY` dengan string acak panjang dan simpan di tempat aman. Kunci ini diperlukan untuk membaca ulang kredensial tersimpan. Kehilangannya berarti semua kredensial harus dimasukkan lagi.
3. Aplikasi mulai kosong; tidak ada data demo.
4. Pasang reverse proxy dengan HTTPS di depan port 8989, lalu set `COOKIE_SECURE=true`. Terminal web memakai WebSocket, jadi proxy harus meneruskan header `Upgrade`. Contoh Nginx ada di `docs/KEAMANAN.md`.
5. Buat kredensial SNMP dan SSH di Admin > Credentials, lalu tambahkan perangkat satu per satu atau lewat Discover.

## Menambah perangkat pertama

Buka Admin > Credentials dan buat satu kredensial SNMP. Untuk v2c cukup isi community. Untuk v3 isi user, level, protokol dan kata sandi autentikasi serta enkripsi. Setelah itu buka Devices > Discover, isi jaringan seperti `10.20.0.0/24`, pilih kredensial, dan mulai pindai. Perangkat yang menjawab SNMP muncul lengkap dengan vendor dan perkiraan peran; tekan Add untuk memasukkannya.

Topologi terisi setelah penemuan link berjalan. Itu terjadi otomatis sekitar dua menit setelah start dan tiap enam jam sesudahnya, atau langsung lewat tombol Rediscover links di halaman Topology. LLDP atau CDP harus aktif di perangkat.

## Tanpa Docker

Cocok untuk pengembangan. Anda perlu Python 3.12 atau lebih baru, PostgreSQL 14 atau lebih baru, dan paket `snmp`, `iputils-ping` serta `traceroute` di sistem.

```bash
createdb node
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL=postgresql://user:pass@localhost:5432/node
export ADMIN_PASSWORD='ganti-ini'
uvicorn app.main:app --port 8989
```

Uji unit tidak butuh database: `python -m pytest tests -q`.

## Pembaruan dan cadangan

Untuk memperbarui, ganti isi folder dengan versi baru lalu jalankan `docker compose up -d --build`. Skema database dibuat ulang secara idempoten pada setiap start, jadi data tetap aman.

Cadangan database:

```bash
docker compose exec db pg_dump -U node node | gzip > node-$(date +%F).sql.gz
```

Cadangkan juga volume `node_data` kalau Anda tidak mengisi `SECRET_KEY`, karena kunci enkripsinya ada di sana.

### Data dari server NODE lain

Login SNMP dan SSH, sumber data, serta backup konfigurasi dienkripsi dengan `SECRET_KEY` server asal. Setelah restore di server baru, semuanya terkunci. Ada dua cara membukanya di Administration > Credentials:

1. **Open with the old key**: masukkan `SECRET_KEY` server asal sekali. Kuncinya ada di berkas `.env` server itu; kalau barisnya kosong, jalankan `docker compose exec app cat /data/secret.key` di server itu. NODE menyimpan ulang datanya dengan kunci server baru. Kunci lama tidak disimpan dan tidak ditulis ke audit log.
2. **Enter again**: isi ulang login dengan nama yang sama. Semua perangkat yang memakainya langsung ikut, tetapi backup konfigurasi lama tetap terkunci.

## Pemecahan masalah

Halaman tidak terbuka. Jalankan `docker compose logs app`. Pesan `waiting for database` yang berulang berarti kata sandi database tidak cocok dengan yang dipakai saat volume dibuat.

Lupa kata sandi admin. Jalankan `docker compose exec db psql -U node node -c "DELETE FROM users WHERE username='admin'"` lalu `docker compose restart app`. Akun dibuat ulang dengan `ADMIN_PASSWORD` dari `.env`. Cara ini hanya bekerja kalau admin itu satu-satunya pengguna, karena akun baru hanya dibuat saat tabel kosong.

Perangkat nyata selalu berstatus down. Periksa dari kontainer: `docker compose exec app ping -c2 10.0.0.1` dan `docker compose exec app snmpget -v2c -c KOMUNITAS 10.0.0.1 1.3.6.1.2.1.1.1.0`. Bila ping gagal, rute dari jaringan Docker ke perangkat tidak ada. Bila SNMP gagal, periksa community, ACL SNMP di perangkat, dan firewall UDP 161.

Topologi kosong. LLDP atau CDP belum aktif, atau perangkat belum punya kredensial SNMP. Tetangga yang tidak ada di daftar perangkat muncul sebagai tetangga tak terkelola, bukan sebagai node.

Terminal web langsung putus. Biasanya reverse proxy belum meneruskan WebSocket. Untuk SSH, periksa juga bahwa algoritma yang ditawarkan perangkat lama masih didukung oleh paramiko.

Backup gagal dengan pesan "no backup command". Profil OS perangkat belum punya perintah backup. Isi di Admin > OS profiles.


## Remote Desktop (RDP/VNC) dan penemuan jaringan

Menu Desktop memakai kontainer `guacd` (sudah ada di `docker-compose.yml`, tidak dibuka ke luar). Perangkat tujuan harus bisa dijangkau dari server NODE lewat port RDP (3389) atau VNC (5900).

Di Docker Desktop (Windows/macOS) kontainer hanya melihat jaringan Docker, jadi penemuan tidak menemukan perangkat LAN. Untuk pemindaian LAN nyata, jalankan di server Linux dengan jaringan host: tambahkan `network_mode: host` pada layanan `app`, hapus `ports`, arahkan `DATABASE_URL` ke `localhost` (publikasikan port 5432 milik `db`), dan publikasikan port 4822 milik `guacd` ke `127.0.0.1` lalu isi `GUACD_HOST=localhost`. Alamat MAC hanya terbaca untuk host di segmen jaringan yang sama dengan server.


## Log, trap dan flow (1.5)

NODE menerima syslog (UDP/TCP 514), SNMP trap (UDP 162), NetFlow/IPFIX (UDP 2055 dan 4739). Arahkan perangkat ke IP server ini.
Ubah port host dengan `SYSLOG_HOST_PORT` dan `TRAP_HOST_PORT` di `.env` bila bentrok.

Catatan penting: di Docker Desktop (Windows/Mac) alamat pengirim paket UDP tampil sebagai gateway Docker, bukan IP perangkat asli.
Syslog tetap dikenali lewat nama host di pesan; trap dan flow tidak. Di server Linux produksi pakai `network_mode: host` untuk app (lalu hapus bagian `ports`) agar IP asli terbaca.
Hanya perangkat yang terdaftar yang bisa memicu alert. Agen server: unduh dari menu Monitor > Servers, jalankan dengan token API bercakupan **`agent`** (Admin > API tokens) melalui variabel lingkungan `NODE_TOKEN` atau `--token-file` (jangan pakai token `write` dan hindari `--token` di argumen CLI).
