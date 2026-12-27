# Integrasi dan API

## Token

Buka Admin > Integration dan buat token. Token diawali `node_` dan hanya ditampilkan sekali. Di database hanya hash-nya yang disimpan. Ada tiga cakupan. Token read setara peran viewer. Token write setara operator. Token agent hanya untuk `/agent/report` dan `/siem/ingest`, dan dipakai oleh agen di server yang dipantau (token yang bocor dari server tidak bisa menjalankan perintah ke perangkat). Tidak ada token yang setara admin; pengelolaan pengguna, kredensial, dan pengaturan hanya lewat sesi admin.

Kirim token di header:

```bash
curl -H "Authorization: Bearer node_xxxxxxxx" http://localhost:8989/api/v1/overview
```

Setiap endpoint di `/api/...` juga tersedia di `/api/v1/...`. Awalan v1 dipakai untuk integrasi supaya kita bisa menjaga kontraknya stabil. Referensi lengkap dan formulir percobaan ada di `/api/docs`.

Permintaan dengan token tidak memerlukan header `X-NODE`. Permintaan dengan cookie sesi yang mengubah data wajib membawa `X-NODE: 1`, sebagai pertahanan terhadap permintaan lintas situs.

## Endpoint yang paling sering dipakai

| Metode | Path | Isi |
| --- | --- | --- |
| GET | `/api/v1/overview?site=` | Ringkasan: hitungan status, alert, skor, trafik 24 jam |
| GET | `/api/v1/devices` | Semua perangkat dengan skor, CPU, memori, jumlah alert |
| GET | `/api/v1/devices/{id}` | Detail, interface, alert, insight, link |
| GET | `/api/v1/devices/{id}/metrics?key=cpu&hours=24` | Deret waktu |
| GET | `/api/v1/alerts?state=active` | Alert dengan analisis. `state` bisa `active`, `resolved`, `all` |
| POST | `/api/v1/alerts/{id}/ack` | Mengakui alert (token write) |
| GET | `/api/v1/insights` | Temuan mesin analisis |
| GET | `/api/v1/topology` | Node, link, tetangga tak terkelola, titik tunggal kegagalan |
| GET | `/api/v1/config/compliance` | Hasil kepatuhan per perangkat dan aturan |
| POST | `/api/v1/config/backup` | Backup sekarang, body `{"device_ids":[1,2]}` (token write) |

Analisis alert dan insight berisi kode, bukan kalimat. Ambil tabel terjemahan dari `/api/i18n`, yang berbentuk `{"en": {"cause.upstream_down": "..."}, "id": {...}}`, lalu ganti `{param}` dengan nilai dari `p`. Contoh kecil:

```js
const t = await (await fetch("/api/i18n")).json();
const say = (it, lang = "id") => t[lang][it.code].replace(/\{(\w+)\}/g, (_, k) => it.p[k]);
say(alert.analysis.cause);
```

## Webhook keluar

Buat kanal webhook di Admin > Notifications. Setiap alert baru, dan setiap alert yang pulih, dikirim sebagai POST JSON. Isi:

```json
{
  "event": "opened",
  "alert_id": 42,
  "severity": "critical",
  "title": "S03-FW is unreachable",
  "device": "S03-FW",
  "kind": "device_down",
  "opened_at": "2026-11-08T09:14:00+00:00",
  "cause": "Upstream device HUB-N-FW is down",
  "confidence": 0.93,
  "evidence": ["..."],
  "actions": ["..."],
  "impact": {"devices": 1, "names": ["S03-FW"], "sites": ["Site 03"]},
  "analysis": {}
}
```

Teks `cause`, `evidence`, dan `actions` sudah dirender dalam bahasa `notify_lang`. Objek `analysis` membawa versi berkode untuk penerima yang ingin merendernya sendiri. Header `Authorization` tambahan bisa diisi di kanal. Pengiriman gagal dicatat di audit log dengan aksi `notify.failed`.

`event` berisi `opened`, `resolved`, `flapping` (masalah yang terus kembali), atau `escalated`. Pada `escalated` ada tambahan `site`, `waiting_min`, dan `on_duty` (`team`, `shift`, `coordinators`).

## Mengawasi NODE dari luar

Pilih salah satu, atau keduanya:

- **NODE mengirim tanda hidup.** Isi alamatnya di Administration > Notifications > Alert rules. NODE mengirim POST setiap 5 menit selama pengukuran berjalan. Penerima memberi peringatan bila kiriman tidak datang, misalnya selama 15 menit.

```json
{"app": "NODE", "version": "2.8.0", "status": "ok", "devices": 126, "devices_down": 2, "critical_alerts": 2, "last_round_s": 12}
```

- **Monitor lain bertanya ke NODE.** `GET /api/health/polling` tanpa login menjawab 200 bila pengukuran berjalan dan 503 bila berhenti.

## Tiket lewat webhook

Tombol **Create ticket** dan tiket otomatis mengirim POST JSON ke alamat aplikasi tiket:

```json
{"alert_id": 42, "code": "NET-DWN-42", "severity": "critical", "title": "S03-FW is unreachable", "device": "S03-FW", "ip": "10.3.0.1", "site": "Site 03", "opened_at": "2026-11-08T09:14:00+00:00", "created_by": "NODE"}
```

Jawaban JSON dengan `number`, `ticket_id`, `key`, `ref`, atau `id` dipakai sebagai nomor tiket. Bila gagal, NODE mencoba lagi setelah 30 menit dengan `alert_id` yang sama, jadi penerima sebaiknya tidak membuat tiket kedua untuk `alert_id` yang sudah ada.

## Menyatukan ke ITOC Dashboard

Ada dua jalur, dan keduanya bisa dipakai bersamaan.

Jalur data. ITOC Dashboard memanggil `/api/v1/overview`, `/devices`, `/alerts`, dan `/insights` dengan token read, lalu menampilkannya di widgetnya sendiri. Ini cara yang disarankan untuk kartu ringkasan, karena Dashboard mengendalikan tampilan dan NODE hanya menyediakan data. Webhook cocok untuk mendorong alert ke Dashboard tanpa polling.

Jalur halaman. Buka NODE di dalam Dashboard sebagai iframe atau tab baru. Cookie sesi bersifat `SameSite=Lax`, jadi iframe lintas situs tidak akan membawanya. Kalau Dashboard dan NODE berada di domain induk yang sama (misalnya `dashboard.contoh.id` dan `core.contoh.id`), login di iframe tetap bekerja bila Anda mengubah atribut cookie di `main.py` sesuai kebutuhan. Untuk single sign-on penuh, langkah berikutnya adalah menambah login lewat token yang diterbitkan Dashboard; itu belum ada di versi 1.0.

Gaya visual sengaja dibedakan dari ITOC Dashboard (grafit dengan aksen teal dan amber, bukan biru navy) supaya dua aplikasi ini tidak tertukar di layar yang sama. Warna ada sebagai variabel CSS di baris pertama `app/static/app.css`, jadi menyamakannya kelak cukup mengganti satu blok.

## Trend Micro

Admin > Integrations > External Data Sources > Add data source. NODE hanya membaca; tidak ada isolasi komputer atau perubahan kebijakan.

| Produk | Alamat | Kunci |
|---|---|---|
| Vision One | pilih region yang sama dengan console Anda, mis. Singapore (`https://api.sg.xdr.trendmicro.com`) | API key dari Administration > API Keys, dengan role yang hanya boleh melihat Endpoint Inventory dan Workbench. Kunci punya masa berlaku; catat tanggalnya |
| Apex Central | alamat server Anda, mis. `https://apexcentral.contoh.local` | Application ID dan API key dari Administration > Settings > Automation API Access Settings |

Jalan pintasnya ada di Security > Endpoint Protection > **Connect Vision One**. Tekan **Test**, lalu **Run now**. **Test** memeriksa endpoint dan alert satu per satu, jadi terlihat izin mana yang belum diberikan. Vision One memberi status agent, versi, dan alert. Apex Central memberi daftar agent yang terdaftar tanpa status pelaporan, jadi statusnya tertulis *Registered*. Alert baru masuk ke Event Logs dengan jenis `trendmicro`; alert yang lebih tua dari satu hari pada penarikan pertama hanya tampil di Endpoint Protection. Komputer dicocokkan ke cabang lewat IP dan subnet di IPAM.

**In the network, no agent** membandingkan daftar agent dengan perangkat yang terlihat satu hari terakhir (tabel ARP firewall, klien Wi-Fi, dan perangkat terdaftar). Yang cocok lewat MAC, IP, atau nama tidak ditampilkan. Jenisnya ditebak dari nama, sistem, dan pembuat kartu jaringan, jadi periksa dulu sebelum menganggapnya pelanggaran.

## CORS

Bila halaman Dashboard memanggil API ini langsung dari browser, isi `CORS_ORIGINS` dengan asalnya, misalnya `https://dashboard.contoh.id`. Dengan token, cookie tidak diperlukan.


## Ringkasan log keamanan harian (untuk TERA)

`GET /api/v1/security/daily` (token baca). Isinya hitungan per hari yang tetap ada setelah log mentah dihapus. Lama simpannya diatur `log_summary_days` (bawaan 1095 hari, 0 = selamanya).

| Parameter | Arti |
| --- | --- |
| `date_from`, `date_to` | tanggal lokal, contoh `2026-12-01`. Bawaan 30 hari terakhir, paling panjang 1100 hari |
| `site` | satu lokasi. Kosong = semua lokasi digabung |
| `by_site=true` | satu baris per hari per lokasi, paling panjang 100 hari per panggilan |
| `top=false` | tanpa daftar teratas, jawabannya jauh lebih kecil |

```bash
curl -H "Authorization: Bearer node_xxxxxxxx" "http://IP-NODE:8989/api/v1/security/daily?date_from=2026-12-01&date_to=2026-12-31&by_site=true&top=false"
```

Jawaban: `schema` (naik bila arti sebuah bidang berubah), `from`, `to`, `tz_offset`, dan `days`. Setiap isi `days`:

- `day`, `site` (kosong = semua lokasi, `(unassigned)` = lokasinya tidak dikenal), dan `final` (`false` untuk hari yang masih berjalan).
- `firewall`: `total`, `critical`, `high`, `medium`, `low`, `blocked`, `let_through` (critical/high yang tidak diblokir), `failed_signins`, `firewalls` (jumlah yang melapor), dan `top` berisi 20 teratas untuk `threats`, `source_ips`, `countries`, `applications`, `url_categories`. `source_ips` dan `countries` hanya menghitung kejadian medium ke atas.
- `logs`: isi Event Logs, yaitu `total`, `severity`, `source`, `panorama` (per jenis log), dan `top.hosts`.
- `complete`: `false` bila sebagian log mentah hari itu sudah terhapus saat pertama kali dihitung.

`firewall` atau `logs` bernilai `null` bila tidak ada datanya. Jangan menjumlahkan keduanya, karena log Panorama tercatat di dua-duanya.

Hari ini dihitung ulang tiap jam dan tiga hari terakhir tiap enam jam, jadi TERA sebaiknya mengambil ulang empat hari terakhir dan menimpa data lamanya (kunci: `day` + `site`).

## Feed untuk ITOC Dashboard

Satu panggilan baca, `GET /api/v1/dashboard/feed` (token baca, parameter `site` opsional). Bidang `schema` naik bila arti sebuah bidang berubah.

| Bidang | Isi | Cocok untuk halaman Dashboard |
| --- | --- | --- |
| `totals`, `by_category`, `by_site` | jumlah, up, down, warn, availability 24 jam per jenis (network, pc, cctv, iot) dan per lokasi | Devices, Ringkasan |
| `by_shift` | availability 24 jam per shift (P, S, M) | filter shift Dashboard |
| `down_devices` | perangkat yang sedang down: nama, IP, lokasi, jenis | Devices (CCTV, Gate, PC) |
| `alerts.open`, `alerts.opened_24h` | alert terbuka, dan jumlah alert 24 jam per tim, shift, severity | Insight, serah terima |
| `insights` | 10 temuan teratas: titik tunggal kegagalan, anomali, kapasitas | Insight |
| `ipam.subnets`, `ipam.unregistered_hosts` | pemakaian per subnet; host hidup yang belum terdaftar | Network, keamanan |
| `config.devices_without_recent_backup` | perangkat jaringan tanpa backup konfigurasi baru | Kelengkapan |
| `duty`, `people` | tim dan shift bertugas; jumlah personel per tim | Jadwal, Personel |

Yang sengaja tidak dikirim: kredensial, isi konfigurasi, dan riwayat sesi. Peta kolom ke Dashboard: `cctv` ke kategori CCTV, `pc` dan `iot` ke kategori baru, `site` ke nama lokasi (cocokkan dengan alias lokasi di Dashboard). Tim, shift, dan pola rotasi bawaan sama dengan Dashboard, jadi `duty.team` dan `duty.shift` bisa dibandingkan langsung.

Peran: model peran sama dengan Dashboard (kunci, label, menu, cakupan). Yang berbeda: NODE memakai tiga tingkat izin (viewer, operator, admin) yang ditegakkan server, sedangkan Dashboard memakai `can_write`, `is_admin`, dan unggahan per sumber data.
