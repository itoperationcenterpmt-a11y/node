# Keamanan

Dokumen ini menjelaskan apa yang sudah dijaga aplikasi, apa yang belum, dan apa yang perlu Anda atur di sekitarnya.

## Yang sudah ada

Kata sandi pengguna disimpan sebagai hash scrypt dengan salt acak. Lima kegagalan login berturut-turut per alamat + nama pengguna (serta 20 kegagalan per alamat IP untuk mencegah *password spraying*) mengunci login selama satu menit. Akun dengan flag `must_change` wajib mengganti kata sandi sebelum dapat mengakses API lain.

Kredensial SNMP dan SSH, rahasia channel notifikasi (password SMTP, header Authorization webhook; URL webhook disamarkan di antarmuka), rahasia integrasi, dan isi snapshot konfigurasi perangkat dienkripsi dengan Fernet (AES-128-CBC dan HMAC) memakai kunci turunan `SECRET_KEY`. Konfigurasi perangkat ikut dienkripsi karena berisi password dan community SNMP. Data lama yang masih teks biasa dienkripsi otomatis saat aplikasi dinyalakan. Antarmuka tidak pernah mengirim balik rahasia itu (channel menampilkan `********`). Token API disimpan sebagai hash SHA-256.

Berkas backup tidak lagi memuat kunci enkripsi, jadi backup yang bocor tidak bisa dibuka sendirian. Simpan `SECRET_KEY` (atau `data/secret.key`) terpisah dan aman; memulihkan backup di mesin baru butuh kunci yang sama. Pakai `SECRET_KEY` acak minimal 32 karakter.

Membuka data dari server lain (`POST /api/admin/unlock`) hanya untuk admin semua site. Kunci lama dikirim lewat koneksi yang sama dengan login, jadi lakukan lewat HTTPS atau dari server itu sendiri. Yang tercatat di audit log hanya jumlah data yang terbuka, bukan kuncinya.

Menu yang dicentang pada sebuah peran juga diperiksa di server, bukan hanya disembunyikan di tampilan. Kode 2FA hanya berlaku satu kali. Admin aktif terakhir tidak bisa dinonaktifkan atau diturunkan. Pada login SSO, akun admin dan akun ber-2FA tidak ditautkan otomatis.

Peran yang dibatasi satu site (`scope = own`) hanya bisa mengakses perangkat, metrik, konfigurasi, compliance, maintenance, interface, CMDB, laporan, feed, terminal, dan perintah di site miliknya sendiri. Hasil push konfigurasi hanya terlihat oleh operator. Mengganti password mengakhiri semua sesi lama pengguna itu, dan `logout` mencabut cookie sesi di sisi server serta memutus sesi RDP/VNC aktif di browser. Respons membawa header CSP ketat, `X-Frame-Options`, `Permissions-Policy`, `HSTS` (saat `COOKIE_SECURE=true`), dan `nosniff`; dokumentasi API interaktif mati kecuali `ENABLE_API_DOCS=true`.

Token API punya tiga cakupan: `read` (viewer), `write` (operator), dan `agent`. Token `agent` hanya boleh mengirim laporan agen dan log; pakai ini untuk agen di server yang dipantau lewat `NODE_TOKEN` atau `--token-file`, jangan pakai `write`.

Sesi memakai cookie bertanda tangan, `HttpOnly` dan `SameSite=Lax`, dengan masa berlaku `session_hours` (bawaan 12 jam). Permintaan yang mengubah data lewat cookie wajib membawa header `X-NODE: 1`. Browser tidak mengirim header khusus lintas situs tanpa izin CORS, sehingga ini menutup CSRF tanpa token tambahan. Wildcard `*` pada `CORS_ORIGINS` ditolak otomatis saat `allow_credentials=true`.

Alat Remote memvalidasi nama host dan OID sebelum dipakai, memblokir target loopback/link-local (proteksi SSRF), dan menjalankan program tanpa shell dengan pemisah argumen `--`. Perintah multi-perangkat hanya menerima awalan baca-saja pada batas kata dan menolak semua karakter kontrol (`\r`, `\n`), pipe (`|`), redirection (`<`, `>`), serta penyambung perintah. Push konfigurasi menolak kata kunci yang merusak, membutuhkan pratinjau, dan meminta konfirmasi jumlah perangkat.

Terminal web memeriksa peran operator dan memeriksa bahwa asal WebSocket (`Origin`) sama dengan host. Terminal SSH/RDP interaktif memakai kredensial personal akun atau login manual sekali pakai (bukan kredensial sistem perangkat). Pembukaan sesi dan perintah terminal (dengan penyamaran kata sandi/secret otomatis) dicatat di audit log.

## Yang perlu Anda ketahui

Kontainer mulai sebagai root hanya untuk menyesuaikan pemilik folder `/data`, lalu aplikasi berjalan sebagai pengguna biasa `node` (uid 10001) tanpa capability Linux. Ping ICMP dan traceroute tetap berfungsi. Jangan hapus `NET_RAW` dari `cap_add` di compose.

Pengujian kredensial SNMP/SSH oleh operator hanya boleh ke perangkat terdaftar di site-nya, supaya kredensial tersimpan tidak bisa dikirim ke alamat lain. Pemeriksaan aplikasi (TCP, TLS) menolak alamat loopback dan link-local, termasuk server NODE sendiri.

Setelah perangkat diganti atau diinstal ulang, admin memakai tombol **Reset host key** di form perangkat.

Host key SSH perangkat menerapkan **TOFU (Trust-On-First-Use)**: sidik jari host key disimpan pada kolom `devices.ssh_host_key` saat koneksi pertama, dan koneksi berikutnya ditolak jika host key berubah (mencegah MITM). Sertifikat TLS untuk RDP dan integrasi diverifikasi secara bawaan (`verify_tls=true`, `ignore_cert=false`).

Di balik reverse proxy (Nginx/Traefik), atur `FORWARDED_ALLOW_IPS` (bawaan `127.0.0.1`) ke IP proxy Anda agar alamat IP asli klien terbaca untuk audit log dan *rate limiting* login.

Push konfigurasi tidak punya rollback otomatis. Backup sebelum dan sesudah tersimpan dan diff-nya terlihat, jadi pemulihan dilakukan dengan mengirim kembali isi backup sebelumnya, secara manual.

SNMP v2c mengirim community dan jawabannya tanpa enkripsi. Administration > Credentials menandai login seperti itu; **How to switch to v3** memuat perintah per merek. Coba di satu switch dulu, tekan **Test**, baru pindahkan sisanya.

Riwayat MAC per port disimpan 30 hari dan riwayat perubahan port 365 hari. Akun yang dibatasi satu site hanya bisa mencari di site-nya.

`/api/health/polling` bisa dibuka tanpa login dan hanya berisi status berjalan atau tidak serta umur putaran terakhir. Header `Authorization` untuk tanda hidup dan webhook tiket tersimpan terenkripsi.

Uji restore memakai database sementara di server database yang sama dan langsung dihapus sesudahnya. Cadangan tidak memuat `SECRET_KEY`; simpan kunci itu terpisah, karena tanpa kunci itu login perangkat di dalam cadangan tidak bisa dibuka.

Telnet mengirim kata sandi tanpa enkripsi. Pakai hanya bila perangkat tidak punya SSH.

Aplikasi melayani HTTP biasa. Letakkan di belakang reverse proxy HTTPS dan set `COOKIE_SECURE=true`.

Menyimpan `SECRET_KEY` di berkas `.env` berarti siapa pun yang bisa membaca berkas itu bisa mendekripsi kredensial dari cadangan database. Batasi izin berkasnya.

## HTTPS bawaan (Caddy)

Isi `.env`, lalu jalankan `docker compose --profile https up -d`:

```
NODE_DOMAIN=10.10.10.5          # nama domain atau IP server
NODE_TLS=internal               # atau alamat email untuk sertifikat publik
BIND=127.0.0.1                  # port 8989 hanya untuk server itu sendiri
COOKIE_SECURE=true
FORWARDED_ALLOW_IPS=*           # aman karena port 8989 sudah tertutup dari luar
```

Dengan `NODE_TLS=internal`, browser memperingatkan sampai sertifikat akar Caddy dipasang di komputer pengguna. Jangan isi `COOKIE_SECURE=true` selama NODE masih dibuka lewat `http://`, karena login akan gagal.

## Mengganti password database yang sudah berjalan

Mengubah `DB_PASSWORD` di `.env` saja tidak cukup, karena PostgreSQL menyimpan password lamanya. Urutannya:

1. `docker compose exec db psql -U node -d node`, lalu `\password node` dan ketik password baru.
2. Isi `DB_PASSWORD` di `.env` dengan password yang sama (huruf dan angka saja).
3. `docker compose up -d`

NODE menulis peringatan di log selama password bawaan masih dipakai.

## Contoh Nginx

```nginx
server {
  listen 443 ssl http2;
  server_name core.contoh.id;
  # ssl_certificate ...

  location / {
    proxy_pass http://127.0.0.1:8989;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 3600s;
  }
}
```

## Saran pengerasan

Batasi akses ke port 8989 dengan firewall atau VPN. Pasang ACL di perangkat jaringan agar SNMP dan SSH hanya diterima dari alamat server ini. Gunakan SNMPv3 `authPriv` di mana bisa. Pakai akun SSH di perangkat dengan hak secukupnya; untuk pemantauan dan backup biasanya akun baca-saja sudah cukup, dan akun dengan hak tulis hanya diperlukan bila Anda memakai fitur Push.
