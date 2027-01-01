# Arsitektur

## Gambaran

NODE adalah satu proses Python. FastAPI melayani API, WebSocket terminal, dan berkas antarmuka. Di proses yang sama berjalan satu thread poller yang mengurus polling, analisis, backup terjadwal, penemuan topologi, dan pembersihan data lama. PostgreSQL menyimpan semuanya.

```
Browser ──HTTP/WebSocket──> FastAPI ──> PostgreSQL
                              │
                              └─ poller (thread)
                                   ├─ ping, snmpget, snmpbulkwalk   ──> perangkat
                                   ├─ paramiko (SSH), asyncio (Telnet) ──> perangkat
                                   └─ mesin Insight dan Analysis
```

Antarmuka adalah HTML, CSS, dan JavaScript biasa tanpa langkah build. Satu-satunya pustaka luar di sisi browser adalah xterm.js, yang disalin ke `app/static/vendor`. Ini membuat image Docker kecil dan menghilangkan ketergantungan pada Node saat deploy.

## Modul

| Berkas | Tugas |
| --- | --- |
| `main.py` | Rute API, WebSocket terminal, pelayan berkas statis |
| `poller.py` | Siklus polling, aturan alert, tugas terjadwal |
| `snmp.py` | Pembungkus CLI net-snmp untuk v1, v2c, v3 |
| `discovery.py` | Pindai jaringan dan pembacaan LLDP dan CDP |
| `topology.py` | Graf dari tabel link, akar, kedalaman, titik tunggal kegagalan |
| `insight.py` | Deteksi anomali, prakiraan kapasitas, skor kesehatan, analisis alert |
| `i18n.py`, `i18n/analysis.json` | Teks analisis dua bahasa |
| `ssh.py` | SSH dan Telnet untuk terminal web, serta pelari perintah |
| `configure.py` | Backup, diff, template, push, kepatuhan |
| `notify.py` | Menyerahkan alert ke antrean notifikasi; isi webhook |
| `deliver.py` | Antrean dan riwayat kirim, penggabungan, percobaan ulang, jam tenang |
| `channels.py` | Telegram, WhatsApp (WAHA), email |
| `notifytext.py`, `brief.py` | Kata-kata pesan; laporan shift, harian, mingguan, bulanan |
| `chatops.py`, `botcmd.py` | Bot Telegram: siapa yang boleh bertanya; perintah dan jawabannya |
| `notifyapi.py` | Administration > Notifications |
| `security.py` | Sesi, token, hash kata sandi, enkripsi kredensial, audit |
| `schema.sql` | Skema database, idempoten |

## Polling

Tiap siklus (60 detik secara bawaan) tiap perangkat aktif dipoll secara paralel. Perangkat nyata dites dengan ping lalu SNMP: sysUpTime, tabel interface (IF-MIB, 64-bit counter), CPU dan memori dari HOST-RESOURCES-MIB atau OID di profil OS. Utilisasi port dihitung dari selisih counter. Hasilnya ditulis ke tabel `metrics` dengan format `(ts, device_id, key, value)`. Key berupa `cpu`, `mem`, `ping_ms`, `up`, `traffic_bps`, dan `if:<port>:in|out|util|err`.

Perangkat dinyatakan down setelah `fail_threshold` polling gagal berturut-turut (bawaan 2). Alert ambang butuh dua polling berturut-turut sebelum dibuka. Data lama dihapus sesuai `retention_days`.

Semua OID adalah angka, tidak ada MIB vendor yang dimuat. Vendor dikenali dari nomor enterprise di sysObjectID melalui tabel `vendor_map`, yang bisa Anda perluas. Cara bicara ke tiap keluarga OS ada di tabel `os_profiles`.

## Topologi

Penemuan link membaca LLDP-MIB (`1.0.8802.1.1.2.1.4.1.1`) dan, bila ada, tabel CDP Cisco. Setiap tetangga dicocokkan dengan perangkat terdaftar lewat alamat manajemen, sysName, atau MAC interface. Yang cocok menjadi baris di tabel `links`, dengan `a_dev < b_dev` supaya satu link fisik tidak tercatat dua kali. Yang tidak cocok masuk ke `unmanaged_neighbors`. Link yang tidak terlihat selama tiga kali interval penemuan dihapus.

Tata letak dihitung di browser dengan simulasi gaya sederhana. Tiap node ditarik ke baris sesuai kedalamannya dari akar, ditolak oleh node lain, dan ditarik oleh link. Hasilnya berupa pohon yang mudah dibaca dan tetap bisa digeser.

## Mesin Insight dan Analysis

Keluaran mesin ini berupa kode dengan parameter, bukan kalimat jadi. `cause.upstream_down` dengan `dev=HUB-N-FW`. Antarmuka mengubahnya menjadi teks dalam bahasa yang sedang dipilih, dan webhook atau email memakai `notify_lang`. Menambah bahasa berarti menambah satu blok di `analysis.json`; kode tidak berubah.

Analisis alert berjalan setelah satu siklus polling selesai, supaya status semua perangkat sudah terbaru. Untuk alert perangkat mati, urutannya begini. Pertama, naik pohon dari perangkat itu ke akar; bila ada leluhur yang juga down, penyebabnya adalah perangkat di atas, keyakinan 93 persen, dan alert ini dikelompokkan di bawah alert leluhur. Kalau tidak ada, periksa port tetangga. Bila port tetangga yang menuju perangkat itu turun sementara tetangga lain naik, dugaannya listrik atau kabel (82 persen). Bila link naik tetapi perangkat bisu, dugaannya perangkat hang. Bila seluruh site mati, dugaannya isolasi site. Untuk lonjakan CPU, analisis mencari perubahan konfigurasi dalam tiga jam terakhir dan port tersibuk. Untuk utilisasi tinggi, analisis menyebut port dan sarannya.

Temuan di luar alert:

Anomali memakai skor-z yang kokoh. Nilai rata-rata enam sampel terakhir dibandingkan dengan median dan MAD dari sampel sebelumnya dalam 26 jam. Median dan MAD dipakai supaya lonjakan lama tidak merusak patokan. Ada lantai skala dan ambang material (misalnya CPU yang naik dari 3 ke 6 persen tidak dianggap temuan). Ambangnya `anomaly_k`, bawaan 3,5.

Prakiraan kapasitas mengambil utilisasi maksimum harian tiap port selama 14 hari terakhir, lalu menarik garis lurus dengan kuadrat terkecil. Temuan dibuat bila kemiringan cukup berarti (minimal 0,15 poin per hari), R kuadrat minimal 0,6, nilai sekarang masih di bawah ambang, dan waktu sampai ambang (`forecast_threshold_pct`, bawaan 80) masih dalam `forecast_horizon_days` (bawaan 90). Keyakinan naik bersama R kuadrat. Perlu minimal tujuh hari data.

Titik tunggal kegagalan dihitung dari topologi: untuk tiap perangkat, bayangkan perangkat itu mati dan hitung berapa perangkat yang terputus dari akar. Perangkat yang memutus paling sedikit dua lainnya ditandai, dengan daftar yang akan terdampak.

Link naik-turun muncul bila sebuah perangkat berganti status empat kali atau lebih dalam satu jam. Alert berisik muncul bila alert jenis yang sama terbuka lima kali atau lebih dalam seminggu pada satu perangkat. Perangkat yang punya kredensial SSH tetapi tidak punya backup baru dalam `backup_stale_days` juga dilaporkan.

Skor kesehatan perangkat berawal dari 100. Dikurangi menurut ketersediaan 24 jam, status down, CPU di atas 70 persen, memori di atas 80 persen, dan alert terbuka (20 per kritis, 8 per peringatan, 2 per info).

## Database

Tabel utama: `devices`, `interfaces`, `metrics`, `links`, `unmanaged_neighbors`, `device_events`, `alerts`, `insights`, `config_snapshots`, `config_templates`, `config_jobs`, `config_rules`, `credentials`, `os_profiles`, `vendor_map`, `settings`, `users`, `api_tokens`, `notify_channels`, dan `audit`. Pada instalasi besar, tabel `metrics` adalah yang tumbuh paling cepat. Indeksnya `(device_id, key, ts DESC)`. Bila Anda memantau ribuan perangkat, partisi tabel itu per hari atau pasang TimescaleDB; skema tidak perlu berubah.
