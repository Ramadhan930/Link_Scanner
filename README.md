# LinkScanner v1.0 — Anomaly & Injection Detector

Tools scanning URL otomatis untuk mendeteksi anomali keamanan web, injeksi berbahaya, konten Judol (Judi Online), dan berbagai ancaman siber lainnya. Dirancang untuk kebutuhan tugas magang Cybersecurity.

---

## Fitur Utama

| Fitur | Keterangan |
|-------|------------|
| **XSS Detection** | `eval()`, `document.write`, `atob()`, event handler berbahaya |
| **Judol Scanner** | Deteksi konten Judi Online tersembunyi di hidden element, footer, komentar HTML |
| **SQL Injection** | Error SQL yang bocor, pola UNION SELECT, dll |
| **Hidden Injection** | Elemen `display:none`, `visibility:hidden`, `<input type="hidden">` |
| **PHP RCE Marker** | `base64_decode`, `shell_exec`, `system()` di response |
| **Malicious iFrame** | iframe 0px, hidden iframe, data: URL |
| **External Script** | Script dari domain asing yang tidak dikenal |
| **Meta Redirect** | Redirect tersembunyi ke domain asing |
| **Encoded Payload** | Hex encoding panjang, Base64 besar, Unicode escape sequence |
| **Advanced Retry** | 3 lapis retry: Desktop UA → Mobile UA → HEAD+GET |
| **Telegram Report** | Kirim ringkasan otomatis ke bot Telegram |
| **JSON + CSV Export** | Laporan detail tersimpan lokal dengan timestamp |

---

## Struktur Proyek

```
link_scanner/
├── main.py                  # Entry point, parsing argumen CLI
├── links.txt                # File input URL (contoh)
├── requirements.txt         # Dependencies Python
├── .env.example             # Template konfigurasi environment
├── results/                 # Output laporan (dibuat otomatis)
│   ├── scan_report_YYYYMMDD_HHMMSS.json
│   └── scan_report_YYYYMMDD_HHMMSS.csv
└── modules/
    ├── __init__.py
    ├── loader.py            # Memuat dan validasi URL dari file
    ├── scanner.py           # Core scanner + anomaly detection
    ├── reporter.py          # Generator laporan JSON, CSV, Telegram
    └── telegram_sender.py   # Integrasi Telegram Bot API
```

---

## Instalasi

### 1. Prasyarat
- Python 3.10 atau lebih baru
- pip

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Konfigurasi (Opsional — untuk fitur Telegram)

Salin `.env.example` menjadi `.env` dan isi nilainya:

```bash
cp .env.example .env
```

Edit file `.env`:
```env
TELEGRAM_BOT_TOKEN=123456789:ABCDefGhIJKlmNoPQRsTUVwxyZ
TELEGRAM_CHAT_ID=-1001234567890
MAX_CONCURRENCY=50
```

---

## Cara Menjalankan

### Scan Dasar
```bash
python main.py -f links.txt
```

### Scan dengan Laporan Telegram (token via argumen)
```bash
python main.py -f links.txt \
  --telegram \
  --bot-token "123456789:ABCDefGhIJKlmNoPQRsTUVwxyZ" \
  --chat-id "-1001234567890"
```

### Scan dengan Konfigurasi dari .env
```bash
python main.py -f links.txt --telegram
```

### Scan + Kirim File Laporan ke Telegram
```bash
python main.py -f links.txt --telegram --send-files
```

### Dry Run (Simulasi tanpa request nyata)
```bash
python main.py -f links.txt --dry-run
```

### Batasi Konkurensi (misal hanya 30 request bersamaan)
```bash
python main.py -f links.txt --concurrency 30
```

### Simpan ke Folder Custom
```bash
python main.py -f links.txt --output /path/ke/hasil/
```

### Tanpa Menyimpan File Laporan
```bash
python main.py -f links.txt --no-save
```

---

## Format File Input (links.txt)

```
# Ini komentar, akan dilewati
https://www.example.com
http://target-site.com/page1
http://target-site.com/product/123

# URL tanpa schema pun otomatis ditambahkan https://
target-site.com/admin
```

- Satu URL per baris
- Baris kosong dan baris dimulai `#` diabaikan
- Duplikat otomatis dihapus
- URL tanpa schema (`http://` atau `https://`) otomatis mendapat `https://`

---

## Pola Anomali yang Dideteksi

### JavaScript Injection
```
eval("..."), document.write(...), atob("..."), unescape("...")
String.fromCharCode(115,108,111,116), fetch("http://attacker.com/...")
new Image().src = "...", navigator.sendBeacon(...)
onerror="eval(...)", onload="fetch(...)"
```

### Judol (Judi Online) — Tersembunyi
```html
<!-- Sisipan di komentar HTML -->
<!-- slot gacor maxwin server thailand anti rungkad -->

<!-- Sisipan di hidden element -->
<div style="display:none">daftar slot online deposit 10rb</div>

<!-- Link tersembunyi -->
<a href="https://judol-site.com" style="display:none">slot gacor</a>
```

### PHP Injection (bocor ke response)
```
base64_decode("..."), shell_exec("..."), system("whoami")
```

### Hidden iFrame
```html
<iframe src="http://attacker.com" width="0" height="0"></iframe>
<iframe style="display:none" src="javascript:..."></iframe>
```

---

## Contoh Output Terminal

```
╔══════════════════════════════════════════════════════════════╗
║           🔍 LINK SCANNER v1.0 — ANOMALY DETECTOR 🔍          ║
╚══════════════════════════════════════════════════════════════╝

[LOADER] Total baris dibaca    : 350
[LOADER] URL valid ditemukan   : 347
[LOADER] Baris dilewati        : 3

[   1/347] AMAN   | HTTP 200 | https://example.com
[   2/347] GAGAL  | https://unreachable-site.com
           └─ Alasan: DNS Unresolved
[   3/347] KRITIS | HTTP 200 | https://hacked-site.com
           ├─ [CRITICAL] JUDOL_INJECTION: Konten Judi Online di elemen TERSEMBUNYI: slot, gacor
           │  Snippet: <div style="display:none">slot gacor maxwin
[   4/347]  WARN  | HTTP 200 | 2 anomali | https://suspicious.com
           ├─ [MEDIUM] ENCODED_PAYLOAD: Long Base64 string in response

Progress ███████████████░░░░░ 274/347 [01:23<00:25, 3.2 URL/s]
```

---

## Contoh Laporan Telegram

```
LAPORAN SCAN LINK SELESAI
Waktu: 2024-01-15T14:30:22
─────────────────────────

STATISTIK UMUM:
• Total URL di-scan   : 347
• Berhasil diakses : 310
• Gagal diakses    : 37
• Aman (clean)    : 285
• Anomali terdeteksi: 25
• Kritis (CRITICAL): 8

🏴‍☠️ TOP 5 URL PALING MENCURIGAKAN:
1. https://hacked-site.com/products
   Jumlah Anomali: 4
   ▸ [CRITICAL] JUDOL_INJECTION: Konten Judi Online di FOOTER
     `slot gacor maxwin server thailand...`
```

---

## Kategori Error yang Terdeteksi

| Kategori | Keterangan |
|----------|------------|
| `DNS Unresolved` | Domain tidak ditemukan di DNS |
| `Connection Refused` | Server menolak koneksi |
| `SSL Certificate Invalid` | Sertifikat SSL bermasalah |
| `Read Timeout` | Server terlalu lambat merespons |
| `Blocked by WAF (403/406)` | Diblokir Web Application Firewall |
| `Too Many Redirects` | Loop redirect (>10 redirect) |
| `Network Unreachable` | Jaringan tidak dapat dijangkau |

---

## Mekanisme Advanced Timeout Bypass

```
Layer 1: Desktop User-Agent + SSL Normal + Timeout 30s
    ↓ (jika timeout/gagal, tunggu 2s)
Layer 2: Mobile User-Agent (Chrome Android) + SSL Disabled + Timeout 45s
    ↓ (jika masih gagal, tunggu 5s)
Layer 3: HEAD request dulu untuk cek server hidup → GET dengan timeout 60s
```

---

## Catatan Keamanan

> ⚠️ **PENTING:** Tools ini hanya untuk keperluan **authorized security testing** dan **magang cybersecurity**. Pastikan Anda memiliki izin dari pemilik website sebelum melakukan scanning. Penggunaan tools ini terhadap sistem tanpa izin dapat melanggar hukum.

---

## Troubleshooting

**Banyak timeout?**
- Kurangi konkurensi: `--concurrency 20`
- Tools sudah otomatis retry 3x dengan backoff

**Telegram tidak menerima pesan?**
- Pastikan bot sudah di-add ke chat/group
- Untuk grup/channel, gunakan chat ID yang diawali `-100`
- Cek token bot di BotFather

**Error "lxml not found"?**
- `pip install lxml` atau tools akan otomatis fallback ke html.parser

---

*LinkScanner v1.0 — Cybersecurity Intern Tool*
