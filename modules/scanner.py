"""
scanner.py - Modul inti untuk scanning URL dan mendeteksi anomali/injeksi berbahaya.
Mendukung: XSS, Judol (Judi Online), SQL Injection marker, Hidden malware, dll.
"""

import asyncio
import re
import ssl
import socket
from typing import Optional
from urllib.parse import urlparse

import aiohttp
from aiohttp import ClientTimeout, TCPConnector
from bs4 import BeautifulSoup
from modules.fingerprint import fingerprint_platform, collect_false_positives, format_platform_line

# ─────────────────────────────────────────────
# KONSTANTA USER-AGENT
# ─────────────────────────────────────────────
UA_DESKTOP = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/125.0.0.0 Safari/537.36"
)
UA_MOBILE = (
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/125.0.0.0 Mobile Safari/537.36"
)

# ─────────────────────────────────────────────
# POLA ANOMALI — JAVASCRIPT INJECTION / XSS
# ─────────────────────────────────────────────
JS_INJECTION_PATTERNS = [
    # Fungsi berbahaya JavaScript
    (re.compile(r'\beval\s*\(', re.IGNORECASE), "eval() call detected"),
    (re.compile(r'\bdocument\.write\s*\(', re.IGNORECASE), "document.write() injection"),
    (re.compile(r'\bdocument\.cookie\b', re.IGNORECASE), "Cookie harvesting attempt"),
    (re.compile(r'\bwindow\.location\s*=', re.IGNORECASE), "Forced redirect via window.location"),
    (re.compile(r'atob\s*\(', re.IGNORECASE), "Base64 decode (atob) detected"),
    (re.compile(r'btoa\s*\(', re.IGNORECASE), "Base64 encode (btoa) detected"),
    (re.compile(r'String\.fromCharCode\s*\(', re.IGNORECASE), "CharCode obfuscation detected"),
    (re.compile(r'unescape\s*\(', re.IGNORECASE), "unescape() obfuscation detected"),
    (re.compile(r'decodeURIComponent\s*\(["\']%[0-9a-fA-F]{2}', re.IGNORECASE), "Encoded URI injection"),
    (re.compile(r'fromCharCode\([0-9,\s]{20,}\)', re.IGNORECASE), "Long CharCode sequence (obfuscation)"),
    # Pengiriman data keluar (exfiltration)
    (re.compile(r'fetch\s*\(\s*["\']https?://(?!.*' + re.escape('same-origin') + r')', re.IGNORECASE), "External fetch() call (exfiltration?)"),
    (re.compile(r'new\s+Image\s*\(\s*\)\.src\s*=', re.IGNORECASE), "Pixel tracking / data exfiltration"),
    (re.compile(r'XMLHttpRequest|\.open\s*\(\s*["\'](?:GET|POST)', re.IGNORECASE), "XHR external request"),
    (re.compile(r'navigator\.sendBeacon\s*\(', re.IGNORECASE), "sendBeacon exfiltration detected"),
    # Event handler berbahaya di HTML
    (re.compile(r'\bon(?:error|load|click|mouseover|focus|blur|submit)\s*=\s*["\']?(?:eval|fetch|document)', re.IGNORECASE), "Malicious event handler attribute"),
]

# ─────────────────────────────────────────────
# POLA ANOMALI — IFRAME BERBAHAYA
# ─────────────────────────────────────────────
IFRAME_PATTERNS = [
    (re.compile(r'<iframe[^>]+style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|width\s*:\s*0|height\s*:\s*0)', re.IGNORECASE), "Hidden iframe (display:none or 0x0)"),
    (re.compile(r'<iframe[^>]+(?:width|height)\s*=\s*["\']?(?:0|1)["\']?', re.IGNORECASE), "Zero/1px iframe (likely hidden)"),
    (re.compile(r'<iframe[^>]+src\s*=\s*["\'](?:data:|javascript:)', re.IGNORECASE), "Iframe with data:/javascript: src"),
]

# ─────────────────────────────────────────────
# POLA ANOMALI — PHP/SERVER-SIDE INJECTION MARKERS
# ─────────────────────────────────────────────
PHP_INJECTION_PATTERNS = [
    (re.compile(r'base64_decode\s*\(', re.IGNORECASE), "base64_decode() PHP injection"),
    (re.compile(r'(?:shell_exec|system|passthru|exec|popen)\s*\(', re.IGNORECASE), "PHP RCE function detected"),
    (re.compile(r'(?:preg_replace|create_function)\s*\(.+/e\b', re.IGNORECASE), "PHP code execution via regex"),
    (re.compile(r'\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[', re.IGNORECASE), "PHP superglobal in response body"),
]

# ─────────────────────────────────────────────
# POLA ANOMALI — SQL INJECTION / ERROR LEAK
# ─────────────────────────────────────────────
SQL_ERROR_PATTERNS = [
    (re.compile(r"(?:SQL syntax|mysql_fetch|ORA-\d{5}|PostgreSQL.*ERROR|Warning.*mysql_|Unclosed quotation mark|Microsoft OLE DB)", re.IGNORECASE), "SQL error message leaked"),
    (re.compile(r"(?:UNION\s+(?:ALL\s+)?SELECT|SELECT\s+.+FROM\s+.+WHERE)", re.IGNORECASE), "SQL UNION/SELECT injection pattern"),
]

# ─────────────────────────────────────────────
# POLA ANOMALI — JUDI ONLINE (JUDOL)
# ─────────────────────────────────────────────
JUDOL_KEYWORDS = [
    # Kata kunci judi/slot umum (Bahasa Indonesia & Inggris)
    "slot", "gacor", "jackpot", "togel", "toto", "casino", "poker",
    "betting", "taruhan", "bandar", "agen slot", "situs slot", "slot88",
    "pragmatic", "pg soft", "habanero", "joker123", "spadegaming",
    "rtp slot", "bocoran slot", "link slot", "slot online", "daftar slot",
    "deposit pulsa", "situs judi", "judi online", "maxwin", "scatter",
    "wild symbol", "free spin", "bonus new member", "deposit 10rb",
    "anti rungkad", "pola slot", "akun pro", "server thailand",
    # Domain / nama situs umum judol
    "777", "88slot", "mpo", "idnplay", "idnsport",
]

JUDOL_PATTERN = re.compile(
    r'\b(?:' + '|'.join(re.escape(k) for k in JUDOL_KEYWORDS) + r')\b',
    re.IGNORECASE
)

# Pola judol yang muncul di area tidak wajar (hidden element / meta / komentar)
JUDOL_IN_HIDDEN_PATTERN = re.compile(
    r'(?:<!--.*?(?:slot|togel|judol|gacor|casino|jackpot).*?-->|'
    r'style\s*=\s*["\'][^"\']*display\s*:\s*none[^"\']*["\'][^>]*>.*?(?:slot|togel|casino))',
    re.IGNORECASE | re.DOTALL
)

# ─────────────────────────────────────────────
# POLA ANOMALI — ENCODED STRINGS MENCURIGAKAN
# ─────────────────────────────────────────────
ENCODED_PATTERNS = [
    # String hex encode panjang yang mencurigakan
    (re.compile(r'(?:\\x[0-9a-fA-F]{2}){10,}'), "Long hex-encoded string (obfuscation)"),
    # Base64 string panjang di body HTML (lebih dari 100 karakter)
    (re.compile(r'[A-Za-z0-9+/]{100,}={0,2}(?=[^A-Za-z0-9+/=]|$)'), "Long Base64 string in response"),
    # Unicode escape sequence
    (re.compile(r'(?:\\u[0-9a-fA-F]{4}){6,}'), "Long Unicode escape sequence (obfuscation)"),
]

# ─────────────────────────────────────────────
# POLA ANOMALI — EXTERNAL SCRIPT INJECTION
# ─────────────────────────────────────────────
EXTERNAL_SCRIPT_PATTERN = re.compile(
    r'<script[^>]+src\s*=\s*["\']?(https?://[^\s"\'>/]+)', re.IGNORECASE
)

# ─────────────────────────────────────────────
# KATEGORI ERROR KONEKSI
# ─────────────────────────────────────────────
def categorize_error(exc: Exception, url: str) -> str:
    """
    Mengkategorikan jenis error koneksi menjadi label yang mudah dipahami.

    Args:
        exc: Exception yang terjadi.
        url: URL yang sedang di-scan.

    Returns:
        String label kategori error.
    """
    err_str = str(exc).lower()
    exc_type = type(exc).__name__

    if "ssl" in err_str or "certificate" in err_str or exc_type in ("SSLError", "CertificateError"):
        return "SSL Certificate Invalid"
    elif "name or service not known" in err_str or "nodename nor servname" in err_str or "dns" in err_str or exc_type == "ClientConnectorDNSError":
        return "DNS Unresolved"
    elif "connection refused" in err_str or exc_type == "ClientConnectorError":
        if "connect call failed" in err_str:
            return "Connection Refused"
        return "Network Unreachable"
    elif "timeout" in err_str or exc_type in ("asyncio.TimeoutError", "ServerTimeoutError"):
        return "Read Timeout (Server terlalu lambat)"
    elif "too many redirects" in err_str or exc_type == "TooManyRedirects":
        return "Too Many Redirects"
    elif "403" in err_str or "406" in err_str:
        return "Blocked by WAF (403/406)"
    elif "network" in err_str or "unreachable" in err_str:
        return "Network Unreachable"
    else:
        return f"Unknown Error ({exc_type}: {str(exc)[:80]})"


# ─────────────────────────────────────────────
# FUNGSI ANALISIS HTML
# ─────────────────────────────────────────────
def analyze_html(
    html: str,
    url: str,
    external_whitelist: list[str] = None,
    tail_html: str = "",
    platforms: list[dict] = None,
) -> dict:
    """
    Menganalisis konten HTML untuk mencari pola anomali.
    Mendukung strategi sandwich (head + tail) untuk menangkap injeksi di footer.
    Menggunakan fingerprint platform untuk suppress false positive yang sah.

    Args:
        html             : Konten HTML (penuh atau potongan awal/head)
        url              : URL asal konten
        external_whitelist: Domain eksternal yang dianggap aman
        tail_html        : Potongan akhir HTML (strategi sandwich untuk footer)
        platforms        : Hasil fingerprint dari fingerprint_platform() — dipakai
                           untuk suppress false positive spesifik platform
                           (contoh: document.write() sah di OJS, bukan serangan)

    Returns:
        Dictionary berisi list anomali yang ditemukan.
    """
    # Kumpulkan label anomali yang merupakan false positive untuk platform ini
    known_false_positives = collect_false_positives(platforms or [])
    anomalies = []
    base_domain = urlparse(url).netloc
    whitelist = external_whitelist or []

    # ── Parse HTML utama (awal halaman) ──
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    # ── Parse tail HTML (akhir halaman) jika ada ──
    # Tail mungkin berisi HTML tidak lengkap/terpotong — wrap dulu agar parser tidak bingung
    soup_tail = None
    if tail_html and tail_html.strip():
        try:
            # Wrap dengan div agar BeautifulSoup bisa parse fragmen HTML
            soup_tail = BeautifulSoup(f"<div id='_tail_'>{tail_html}</div>", "lxml")
        except Exception:
            soup_tail = BeautifulSoup(f"<div id='_tail_'>{tail_html}</div>", "html.parser")

    # ── Ekstrak area kritis dari HTML awal ──
    head_tag    = soup.find("head")
    header_tag  = soup.find("header")
    footer_tag  = soup.find("footer")   # Mungkin None jika footer di akhir halaman

    # ── Ekstrak footer dari tail HTML (strategi sandwich) ──
    # Footer sering diletakkan di akhir body, sehingga tidak ada di 16KB pertama
    tail_footer_tag = None
    if soup_tail:
        tail_footer_tag = soup_tail.find("footer")

    # Gunakan footer terbaik: dari awal atau dari tail
    effective_footer = footer_tag or tail_footer_tag

    # Gabungkan area kritis: head + header + footer (dari manapun sumbernya)
    critical_html = ""
    if head_tag:
        critical_html += str(head_tag)
    if header_tag:
        critical_html += str(header_tag)
    if effective_footer:
        critical_html += str(effective_footer)

    # ── Gabungkan semua HTML untuk pencarian menyeluruh ──
    # full_html = HTML awal + HTML akhir (tail) jika ada
    full_html = str(soup)
    if tail_html:
        full_html += "\n" + tail_html  # Tambahkan raw tail untuk regex yang tidak butuh parser

    # Tandai apakah kita punya coverage footer
    footer_coverage = "full" if footer_tag else ("tail_only" if tail_footer_tag else "none")

    # ── 1. Cari script injection di area kritis (head + header + footer) ──
    for pattern, label in JS_INJECTION_PATTERNS:
        matches = pattern.findall(critical_html)
        if matches:
            anomalies.append({
                "type": "JS_INJECTION",
                "label": label,
                "location": "head/header/footer",
                "snippet": matches[0][:120] if matches else "",
                "severity": "HIGH"
            })
        # Jika tidak ketemu di critical_html awal, cek juga di raw tail
        # (menangkap script injection yang ditaruh di footer akhir halaman)
        elif tail_html and pattern.search(tail_html):
            m = pattern.search(tail_html)
            anomalies.append({
                "type": "JS_INJECTION",
                "label": f"{label} (ditemukan di TAIL/footer akhir halaman)",
                "location": "tail/footer (akhir halaman)",
                "snippet": m.group(0)[:120],
                "severity": "HIGH"
            })

    # ── 2. Cari di seluruh HTML (termasuk hidden elements) ──
    full_html = str(soup)

    # Cek elemen tersembunyi (display:none, visibility:hidden)
    hidden_elements = soup.find_all(
        style=re.compile(r'display\s*:\s*none|visibility\s*:\s*hidden', re.IGNORECASE)
    )
    hidden_elements += soup.find_all("input", {"type": "hidden"})
    hidden_html = " ".join(str(e) for e in hidden_elements)

    # Analisis elemen tersembunyi
    for pattern, label in JS_INJECTION_PATTERNS:
        if pattern.search(hidden_html):
            anomalies.append({
                "type": "HIDDEN_INJECTION",
                "label": f"{label} (dalam hidden element)",
                "location": "hidden element",
                "snippet": pattern.search(hidden_html).group(0)[:120],
                "severity": "CRITICAL"
            })

    # ── 3. Cek iframe mencurigakan (full_html sudah termasuk tail jika ada) ──
    for pattern, label in IFRAME_PATTERNS:
        match = pattern.search(full_html)
        if match:
            # Tentukan lokasi: apakah ditemukan di tail atau di awal
            snippet_str = match.group(0)
            in_tail = tail_html and pattern.search(tail_html) and not pattern.search(str(soup))
            location = "footer/tail (akhir halaman)" if in_tail else "body"
            anomalies.append({
                "type": "MALICIOUS_IFRAME",
                "label": f"{label}{' (di footer/akhir halaman)' if in_tail else ''}",
                "location": location,
                "snippet": snippet_str[:120],
                "severity": "HIGH"
            })

    # ── 4. Cek PHP injection markers yang bocor di response ──
    for pattern, label in PHP_INJECTION_PATTERNS:
        if pattern.search(full_html):
            anomalies.append({
                "type": "PHP_INJECTION",
                "label": label,
                "location": "body",
                "snippet": pattern.search(full_html).group(0)[:120],
                "severity": "HIGH"
            })

    # ── 5. Cek SQL error / injection ──
    for pattern, label in SQL_ERROR_PATTERNS:
        if pattern.search(full_html):
            anomalies.append({
                "type": "SQL_INJECTION",
                "label": label,
                "location": "body",
                "snippet": pattern.search(full_html).group(0)[:120],
                "severity": "MEDIUM"
            })

    # ── 6. Cek Judol / Judi Online ──
    # Pertama cek di area tersembunyi (sangat mencurigakan)
    judol_hidden = JUDOL_PATTERN.findall(hidden_html)
    if judol_hidden:
        anomalies.append({
            "type": "JUDOL_INJECTION",
            "label": f"Konten Judi Online di elemen TERSEMBUNYI: {', '.join(set(judol_hidden[:5]))}",
            "location": "hidden element",
            "snippet": hidden_html[:150],
            "severity": "CRITICAL"
        })

    # Cek di footer (sering dijadikan tempat sisipan judol)
    # Pakai effective_footer yang bisa dari awal ATAU dari tail (sandwich)
    if effective_footer:
        judol_footer = JUDOL_PATTERN.findall(str(effective_footer))
        if len(judol_footer) >= 3:  # Threshold: 3+ keyword judol = mencurigakan
            # Tandai sumber footer dalam label untuk transparansi laporan
            footer_src = "FOOTER (tail/akhir halaman)" if tail_footer_tag and not footer_tag else "FOOTER"
            anomalies.append({
                "type": "JUDOL_INJECTION",
                "label": f"Konten Judi Online di {footer_src} ({len(judol_footer)} keyword): {', '.join(set(judol_footer[:5]))}",
                "location": f"footer [{footer_coverage}]",
                "snippet": str(effective_footer)[:200],
                "severity": "CRITICAL"
            })

    # Scan raw tail HTML langsung dengan regex (untuk kasus footer tidak punya tag <footer>
    # tapi injeksi ditaruh di div/span tersembunyi di bagian bawah halaman)
    if tail_html:
        judol_in_tail_raw = JUDOL_PATTERN.findall(tail_html)
        # Hanya flag jika keyword judol banyak dan tidak ada <footer> tag yang sudah di-scan
        if len(judol_in_tail_raw) >= 3 and not effective_footer:
            anomalies.append({
                "type": "JUDOL_INJECTION",
                "label": f"Konten Judi Online di AKHIR HALAMAN tanpa tag footer ({len(judol_in_tail_raw)} keyword): {', '.join(set(judol_in_tail_raw[:5]))}",
                "location": "tail (raw, no footer tag)",
                "snippet": tail_html[:200],
                "severity": "CRITICAL"
            })

    # Cek di komentar HTML (teknik SEO poisoning judol)
    comments = soup.find_all(string=lambda text: isinstance(text, str) and
                              any(k in text.lower() for k in JUDOL_KEYWORDS))
    for comment in comments:
        parent_tag = getattr(comment, 'parent', None)
        if parent_tag and parent_tag.name in ('style', 'script', None.__class__):
            pass  # False positive dari CSS/JS
        else:
            judol_in_comment = JUDOL_PATTERN.findall(str(comment))
            if judol_in_comment:
                anomalies.append({
                    "type": "JUDOL_SEO_POISON",
                    "label": f"SEO Poisoning Judol dalam konten tersembunyi: {', '.join(set(judol_in_comment[:5]))}",
                    "location": "hidden text / comment",
                    "snippet": str(comment)[:200],
                    "severity": "HIGH"
                })

    # Cek link judol (href mengarah ke domain judol)
    all_links = soup.find_all("a", href=True)
    judol_links = []
    for a in all_links:
        href = a.get("href", "")
        text = a.get_text(strip=True)
        # Cek apakah teks atau href mengandung keyword judol
        if JUDOL_PATTERN.search(href) or JUDOL_PATTERN.search(text):
            judol_links.append(f"{text[:40]} -> {href[:80]}")
    if judol_links:
        anomalies.append({
            "type": "JUDOL_LINK",
            "label": f"Link Judi Online ditemukan ({len(judol_links)} link)",
            "location": "anchor tags",
            "snippet": " | ".join(judol_links[:3]),
            "severity": "HIGH"
        })

    # ── 7. Cek encoded string mencurigakan ──
    for pattern, label in ENCODED_PATTERNS:
        matches = pattern.findall(critical_html)
        if matches:
            anomalies.append({
                "type": "ENCODED_PAYLOAD",
                "label": label,
                "location": "head/header/footer",
                "snippet": matches[0][:120],
                "severity": "MEDIUM"
            })

    # ── 8. Cek external script dari domain asing ──
    scripts = EXTERNAL_SCRIPT_PATTERN.findall(full_html)
    for src in scripts:
        src_domain = urlparse(src).netloc
        # Hanya flag jika domain berbeda dari domain sumber DAN tidak di whitelist
        is_whitelisted = any(w in src_domain for w in whitelist)
        is_same = base_domain in src_domain or src_domain in base_domain
        if not is_same and not is_whitelisted:
            anomalies.append({
                "type": "EXTERNAL_SCRIPT",
                "label": f"Script dari domain asing: {src_domain}",
                "location": "script tag",
                "snippet": src[:120],
                "severity": "LOW"
            })

    # ── 9. Cek meta refresh redirect mencurigakan ──
    meta_refresh = soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.IGNORECASE)})
    if meta_refresh:
        content = meta_refresh.get("content", "")
        if "url=" in content.lower():
            redirect_url = content.split("url=")[-1].strip().strip("'\"")
            redirect_domain = urlparse(redirect_url).netloc
            if redirect_domain and redirect_domain != base_domain:
                anomalies.append({
                    "type": "META_REDIRECT",
                    "label": f"Meta refresh redirect ke domain asing: {redirect_domain}",
                    "location": "head meta",
                    "snippet": content[:120],
                    "severity": "MEDIUM"
                })

    # ── Filter false positive berdasarkan platform yang terdeteksi ──
    # Contoh: document.write() dan unescape() adalah pola NORMAL di OJS 2.x/3.x
    # Jika kita tidak filter, setiap halaman OJS akan muncul sebagai HIGH anomali
    # padahal itu hanya bagian dari template OJS yang sah.
    if known_false_positives:
        original_count = len(anomalies)
        anomalies = [
            a for a in anomalies
            if a.get("label") not in known_false_positives
        ]
        suppressed = original_count - len(anomalies)
        if suppressed > 0:
            anomalies.append({
                "type":     "INFO_SUPPRESSED",
                "label":    f"{suppressed} anomali disuppress sebagai false positive platform ({', '.join(sorted(known_false_positives))})",
                "location": "scanner engine",
                "snippet":  "",
                "severity": "INFO",
            })

    return {
        "anomalies":      anomalies,
        "anomaly_count":  sum(1 for a in anomalies if a["severity"] != "INFO"),
        "has_critical":   any(a["severity"] == "CRITICAL" for a in anomalies),
        "footer_coverage": footer_coverage,
    }


# ─────────────────────────────────────────────
# KONSTANTA PARTIAL DOWNLOAD — STRATEGI SANDWICH
# ─────────────────────────────────────────────
# Serangan injeksi muncul di DUA lokasi berbeda:
#   - HEAD / awal HTML : XSS, script asing, meta redirect
#   - FOOTER / akhir   : Judol, SEO poisoning, iframe tersembunyi
#
# Strategi: baca HEAD_BYTES pertama + TAIL_BYTES terakhir ("sandwich")
# Gabungan 16KB + 8KB = 24KB total — jauh lebih efisien dari download penuh
# tapi tetap menangkap injeksi di footer yang selama ini terlewat.

HEAD_READ_BYTES   = 16 * 1024   # 16 KB — untuk deteksi head/header/body awal
TAIL_READ_BYTES   =  8 * 1024   #  8 KB — untuk deteksi footer/penutup HTML
PARTIAL_READ_BYTES = HEAD_READ_BYTES  # Alias backward-compat untuk _read_partial_body

# Ukuran chunk streaming per iterasi
STREAM_CHUNK_SIZE = 4096                # 4 KB per chunk

# Batas Content-Length yang dianggap "file besar" → skip body, hanya HEAD
LARGE_FILE_THRESHOLD = 1 * 1024 * 1024  # 1 MB

# Batas ukuran body untuk strategi sandwich penuh (baca head + lanjut sampai tail)
# Jika halaman < SANDWICH_THRESHOLD, baca semuanya sekaligus (tidak perlu sandwich)
SANDWICH_THRESHOLD = 80 * 1024  # 80 KB — di bawah ini langsung baca penuh

# ─────────────────────────────────────────────
# PHASED TIMEOUT: setiap tahap punya batas waktu sendiri
# ─────────────────────────────────────────────
# Timeout untuk server kampus/shared hosting yang lambat generate halaman
# Nilai sebelumnya (10/15/20) terlalu kecil untuk OJS di server ppj.unp.ac.id
TIMEOUT_CONNECT   = 30   # detik — TCP handshake (naik dari 10 → 30)
TIMEOUT_HEADER    = 25   # detik — terima seluruh header HTTP (naik dari 15 → 25)
TIMEOUT_BODY_READ = 30   # detik — baca 16 KB pertama body (naik dari 20 → 30)
TIMEOUT_REDIRECT  = 8    # detik — toleransi redirect chain (naik dari 5 → 8)

# ─────────────────────────────────────────────
# HELPER: baca body dengan batas waktu dan ukuran
# ─────────────────────────────────────────────
async def _read_partial_body(content, max_bytes: int, timeout_sec: float) -> bytes:
    """
    Membaca stream body secara parsial hingga max_bytes atau timeout.
    Menggunakan asyncio.wait_for() per iterasi chunk agar timeout akurat
    di level body, bukan level koneksi keseluruhan.

    Args:
        content  : aiohttp.StreamReader (resp.content)
        max_bytes: Batas maksimal byte yang dibaca
        timeout_sec: Batas waktu total (detik) untuk baca body

    Returns:
        bytes yang berhasil dibaca (mungkin < max_bytes jika timeout)

    Raises:
        asyncio.TimeoutError jika kehabisan waktu sebelum selesai
    """
    body = b""
    deadline = asyncio.get_event_loop().time() + timeout_sec

    while len(body) < max_bytes:
        sisa_waktu = deadline - asyncio.get_event_loop().time()
        if sisa_waktu <= 0:
            raise asyncio.TimeoutError("Body read deadline exceeded")

        try:
            chunk = await asyncio.wait_for(
                content.read(STREAM_CHUNK_SIZE),
                timeout=min(sisa_waktu, 5.0)  # chunk timeout maks 5 detik
            )
        except asyncio.TimeoutError:
            raise asyncio.TimeoutError("Body read timeout mid-stream")

        if not chunk:
            break  # EOF — server selesai mengirim sebelum batas kita

        body += chunk

    return body


# ─────────────────────────────────────────────
# HELPER: baca body dengan strategi SANDWICH (head + tail)
# ─────────────────────────────────────────────
async def _read_sandwich_body(
    content,
    head_bytes: int,
    tail_bytes: int,
    timeout_sec: float,
    content_length: int | None = None,
) -> tuple[bytes, bool]:
    """
    Strategi Sandwich: baca HEAD_BYTES pertama, lanjutkan streaming (buang tengah),
    simpan TAIL_BYTES terakhir. Hasil: potongan awal + potongan akhir HTML.

    Mengapa ini penting:
        - Injeksi di <head> / awal body → tertangkap di HEAD_BYTES
        - Injeksi di <footer> / akhir body → tertangkap di TAIL_BYTES
        - Tengah halaman (konten artikel biasa) dibuang — hemat bandwidth

    Flow:
        1. Baca head_bytes pertama secara normal
        2. Jika halaman kecil (< head_bytes + tail_bytes): sudah selesai
        3. Jika besar: lanjut stream tapi hanya simpan TAIL_BYTES terakhir
           menggunakan sliding window (deque)
        4. Gabungkan head + separator + tail

    Args:
        content       : aiohttp.StreamReader
        head_bytes    : Jumlah byte untuk dibaca dari awal
        tail_bytes    : Jumlah byte untuk disimpan dari akhir
        timeout_sec   : Batas waktu total seluruh operasi baca
        content_length: Nilai Content-Length dari header (opsional, untuk optimasi)

    Returns:
        (combined_bytes, is_complete)
        combined_bytes : head + b'[...]' + tail (atau full body jika kecil)
        is_complete    : True jika seluruh body berhasil dibaca
    """
    from collections import deque

    deadline = asyncio.get_event_loop().time() + timeout_sec
    head_data = b""
    # sliding_window menyimpan chunks untuk membentuk tail_bytes terakhir
    sliding_window: deque[bytes] = deque()
    sliding_size = 0
    total_read = 0
    head_done = False

    async def _next_chunk(max_wait: float = 5.0) -> bytes:
        """Baca satu chunk dengan timeout adaptif."""
        sisa = deadline - asyncio.get_event_loop().time()
        if sisa <= 0:
            raise asyncio.TimeoutError("Sandwich read deadline exceeded")
        return await asyncio.wait_for(
            content.read(STREAM_CHUNK_SIZE),
            timeout=min(sisa, max_wait)
        )

    # ── Fase 1: Baca head_bytes pertama ──
    while len(head_data) < head_bytes:
        try:
            chunk = await _next_chunk()
        except asyncio.TimeoutError:
            # Timeout di fase head — kembalikan apa yang sudah ada
            return head_data, False
        if not chunk:
            # EOF sebelum head penuh — halaman memang kecil
            return head_data, True
        head_data += chunk
        total_read += len(chunk)

    # Jika Content-Length kecil (< head+tail), kita sudah dapat hampir semuanya
    if content_length and content_length <= head_bytes + tail_bytes:
        # Baca sisa yang pendek
        while True:
            try:
                chunk = await _next_chunk(max_wait=3.0)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            head_data += chunk
        return head_data, True

    # ── Fase 2: Stream tengah, hanya simpan tail_bytes terakhir ──
    # Gunakan sliding window (deque) — buang depan saat ukuran melebihi tail_bytes
    while True:
        try:
            chunk = await _next_chunk()
        except asyncio.TimeoutError:
            break  # Timeout di tengah — pakai tail yang sudah terkumpul
        if not chunk:
            # EOF normal
            # Gabungkan head + separator + tail
            tail_data = b"".join(sliding_window)[-tail_bytes:]
            separator = b"\n<!-- [LinkScanner: konten tengah dilewati] -->\n"
            return head_data[:head_bytes] + separator + tail_data, True

        # Tambahkan ke sliding window
        sliding_window.append(chunk)
        sliding_size += len(chunk)
        total_read += len(chunk)

        # Buang chunk lama jika window sudah terlalu besar (jaga max 2x tail_bytes)
        while sliding_size > tail_bytes * 2 and sliding_window:
            removed = sliding_window.popleft()
            sliding_size -= len(removed)

    # Keluar karena timeout — ambil tail dari apa yang ada di window
    tail_data = b"".join(sliding_window)[-tail_bytes:] if sliding_window else b""
    separator = b"\n<!-- [LinkScanner: konten tengah dilewati] -->\n"
    combined = head_data[:head_bytes] + (separator + tail_data if tail_data else b"")
    return combined, False


# ─────────────────────────────────────────────
# HELPER: lakukan HEAD request untuk cek server & Content-Length
# ─────────────────────────────────────────────
async def _try_head_request(
    session: aiohttp.ClientSession,
    url: str,
    headers: dict,
    ssl_param,
) -> tuple[int | None, int | None, str, str]:
    """
    Melakukan HEAD request ke URL untuk cek server hidup dan Content-Length.

    Returns:
        (status_code, content_length, content_type, server_header)
        Semua None jika HEAD gagal.
    """
    try:
        head_timeout = ClientTimeout(
            connect=TIMEOUT_CONNECT,
            sock_read=TIMEOUT_HEADER,
            total=TIMEOUT_CONNECT + TIMEOUT_HEADER + TIMEOUT_REDIRECT,
        )
        async with session.head(
            url,
            headers=headers,
            ssl=ssl_param,
            timeout=head_timeout,
            allow_redirects=True,
            max_redirects=5,
        ) as resp:
            cl = resp.headers.get("Content-Length")
            content_length = int(cl) if cl and cl.isdigit() else None
            return (
                resp.status,
                content_length,
                resp.headers.get("Content-Type", ""),
                resp.headers.get("Server", ""),
            )
    except Exception:
        return (None, None, "", "")


# ─────────────────────────────────────────────
# HELPER: bangun URL HTTP fallback dari HTTPS yang gagal
# ─────────────────────────────────────────────
def _to_http_fallback(url: str) -> str | None:
    """
    Jika URL adalah HTTPS dan gagal, coba versi HTTP-nya.
    Ini menangani kasus ejournal.unp.ac.id di mana port 443 kadang tertutup
    tapi port 80 (HTTP) masih bisa diakses.

    Args:
        url: URL HTTPS asli

    Returns:
        URL versi HTTP, atau None jika url sudah HTTP (tidak perlu fallback)
    """
    if url.startswith("https://"):
        return "http://" + url[8:]  # Ganti schema, jaga path/query tetap sama
    return None  # Sudah HTTP, tidak perlu fallback


# ─────────────────────────────────────────────
# FUNGSI SCANNER UTAMA (ASYNC) — PHASED TIMEOUT
# ─────────────────────────────────────────────
async def scan_url(
    url: str,
    session: aiohttp.ClientSession,
    semaphore: asyncio.Semaphore,
    is_large_file: bool = False,
    dry_run: bool = False,
    external_whitelist: list[str] = None,
) -> dict:
    """
    Scanning satu URL dengan strategi Phased Timeout + Partial Download 16 KB.

    ALUR (3 ATTEMPT + 1 HTTP SCHEMA FALLBACK):
    ┌─ Attempt 1 ─────────────────────────────────────────────────────┐
    │  UA: Mobile Chrome (ringan, diterima server kampus/OJS)         │
    │  Fase 1 — Connect    : timeout 30 detik (TCP handshake)         │
    │  Fase 2 — Header     : timeout 25 detik (terima HTTP headers)   │
    │  Fase 3 — Body read  : timeout 30 detik, STOP di 16 KB          │
    │  → Jika body timeout TAPI header OK: reachable=True, partial    │
    └──────────────────────────────────────────────────────────────────┘
    ┌─ Attempt 2 (jika Attempt 1 gagal total) ────────────────────────┐
    │  UA: Desktop Chrome + Accept header eksplisit                   │
    │  SSL: disabled (ssl=False) untuk bypass sertifikat bermasalah   │
    │  Jeda 1 detik sebelum mulai                                     │
    └──────────────────────────────────────────────────────────────────┘
    ┌─ Attempt 3 — HTTP Schema Fallback (khusus HTTPS yang gagal) ────┐
    │  Jika URL adalah https:// dan gagal di Attempt 1+2:            │
    │  Coba versi http:// dengan UA Desktop + ssl=None                │
    │  Menangani kasus ejournal.unp.ac.id (port 443 kadang tertutup) │
    └──────────────────────────────────────────────────────────────────┘
    ┌─ Fallback HEAD (jika semua GET gagal) ──────────────────────────┐
    │  Satu HEAD request terakhir untuk konfirmasi server hidup       │
    │  Jika HEAD OK → reachable=True, hanya header tersedia           │
    └──────────────────────────────────────────────────────────────────┘

    Kategori error:
    - "Network Unreachable"              : gagal TCP connect
    - "Server Unresponsive (No Header)"  : TCP ok tapi header tidak datang
    - "Partial Content (Timeout on Body)": header OK, body timeout → reachable=True
    - "Blocked by WAF/Rate-limit"        : HTTP 403/406/429

    Args:
        url              : URL yang akan di-scan
        session          : aiohttp ClientSession reusable
        semaphore        : asyncio.Semaphore untuk batasi konkurensi
        is_large_file    : Jika True, hanya HEAD (skip body parsing)
        dry_run          : Simulasi tanpa request nyata
        external_whitelist: Domain asing yang dianggap aman

    Returns:
        dict hasil scan (kompatibel dengan kolom CSV: attempts, reachable, error_category)
    """
    from colorama import Fore, Style  # Import di sini agar tidak circular

    result = {
        "url": url,
        "status": None,
        "reachable": False,
        "error": None,
        "error_category": None,
        "anomalies": [],
        "anomaly_count": 0,
        "has_critical": False,
        "content_type": None,
        "server_header": None,
        "is_large_file": is_large_file,
        "attempts": 0,
        "platforms": [],              # List platform yang terdeteksi
        "platform_summary": "N/A",   # Format ringkasan satu baris X-Ray
        "footer_coverage": "none",   # "full"|"tail_only"|"sandwich"|"none"
        "scan_strategy": "none",     # "full"|"sandwich"|"head_only"|"none" 
        "scan_strategy": "none",       # "full" | "sandwich" | "head_only" | "none"
        "footer_coverage": "unknown",  # "full" | "tail_only" | "none" | "unknown"
        "platform"          : "Unknown",
        "platform_version"  : "unknown",
        "platform_confidence": "LOW",
        "platform_signals"  : [],
    }

    # ── DRY RUN: simulasi tanpa request ──
    if dry_run:
        result["reachable"] = True
        result["status"] = 200
        result["error"] = "DRY RUN - Tidak ada request nyata"
        return result

    # ── Konfigurasi per attempt ──
    # Attempt 1: Mobile UA — ringan, diterima server kampus/OJS
    # Attempt 2: Desktop UA + ssl=False — bypass SSL verify bermasalah
    # Attempt 3: HTTP fallback — khusus jika URL HTTPS gagal di attempt 1+2
    #            menangani kasus port 443 kadang tertutup (ejournal.unp.ac.id)
    http_fallback_url = _to_http_fallback(url)  # None jika URL sudah HTTP
    attempt_configs = [
        {
            "url_override": None,            # Gunakan URL asli
            "ua": UA_MOBILE,
            "ssl": None,                     # SSL verify normal
            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
        {
            "url_override": None,            # Gunakan URL asli
            "ua": UA_DESKTOP,
            "ssl": False,                    # Nonaktifkan SSL verify
            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        },
    ]
    # Tambah attempt 3 hanya jika ada HTTP fallback (URL asli adalah HTTPS)
    if http_fallback_url:
        attempt_configs.append({
            "url_override": http_fallback_url,  # Coba versi http://
            "ua": UA_DESKTOP,
            "ssl": None,                        # ssl=None untuk HTTP (tidak relevan)
            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        })

    async with semaphore:
        last_exception = None
        header_received = False  # Flag: apakah header HTTP sudah diterima

        total_attempts = len(attempt_configs)
        for attempt_idx, cfg in enumerate(attempt_configs):
            result["attempts"] = attempt_idx + 1

            # Jeda antar retry: 1 detik untuk attempt 2, 2 detik untuk attempt 3
            if attempt_idx > 0:
                await asyncio.sleep(1 if attempt_idx == 1 else 2)

            # Gunakan url_override jika ada (untuk HTTP schema fallback)
            target_url = cfg.get("url_override") or url

            headers = {
                "User-Agent": cfg["ua"],
                "Accept": cfg["accept"],
                "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
                "Accept-Encoding": "gzip, deflate, br",
                "DNT": "1",
                "Upgrade-Insecure-Requests": "1",
                "Connection": "close",
            }
            ssl_param = cfg["ssl"]

            # Timeout phased — body timeout dikelola terpisah di _read_partial_body
            phase_timeout = ClientTimeout(
                connect=TIMEOUT_CONNECT,
                sock_connect=TIMEOUT_CONNECT,
                sock_read=TIMEOUT_HEADER,
                total=TIMEOUT_CONNECT + TIMEOUT_HEADER + TIMEOUT_REDIRECT,
            )

            # Label informatif: tandai jika ini HTTP fallback
            is_http_fallback = cfg.get("url_override") is not None
            fallback_label = " [HTTP FALLBACK]" if is_http_fallback else ""
            print(
                f"{Fore.BLUE}  [INFO] Mencoba connect ke {target_url[:65]}{fallback_label}  "
                f"(attempt {attempt_idx + 1}/{total_attempts}){Style.RESET_ALL}"
            )

            try:
                # ────────────────────────────────────────────
                # HANDLE: file besar — langsung HEAD saja
                # ────────────────────────────────────────────
                if is_large_file:
                    status, cl, ct, srv = await _try_head_request(
                        session, target_url, headers, ssl_param
                    )
                    if status is not None:
                        result["status"] = status
                        result["reachable"] = status < 500
                        result["content_type"] = ct
                        result["server_header"] = srv
                        result["is_large_file"] = True
                        # Catat URL yang akhirnya berhasil (bisa HTTP fallback)
                        if target_url != url:
                            result["error"] = f"Diakses via HTTP fallback: {target_url}"
                        return result
                    # HEAD gagal → lanjut attempt berikutnya
                    continue

                # ────────────────────────────────────────────
                # FASE 1 + 2: Buka koneksi dan terima header
                # ────────────────────────────────────────────
                async with session.get(
                    target_url,             # Gunakan target_url (bisa HTTP fallback)
                    headers=headers,
                    ssl=ssl_param,
                    timeout=phase_timeout,
                    allow_redirects=True,
                    max_redirects=5,
                ) as resp:
                    # ── Header berhasil diterima ──
                    header_received = True
                    result["status"] = resp.status
                    result["content_type"] = resp.headers.get("Content-Type", "")
                    result["server_header"] = resp.headers.get("Server", "")
                    # Tandai jika sukses via HTTP fallback
                    if target_url != url:
                        result["error"] = f"Diakses via HTTP fallback (port 80): {target_url}"

                    print(
                        f"{Fore.GREEN}  [SUCCESS] Header diterima "
                        f"(HTTP {resp.status}){' via HTTP fallback' if target_url != url else ''}, "
                        f"membaca 16KB pertama... {target_url[:50]}{Style.RESET_ALL}"
                    )

                    # ── Cek WAF / Rate-limit ──
                    if resp.status in (403, 406, 429):
                        result["reachable"] = True  # Server hidup, tapi memblokir
                        result["error_category"] = (
                            f"Blocked by WAF/Rate-limit (HTTP {resp.status})"
                        )
                        result["error"] = f"HTTP {resp.status}"
                        return result

                    # ── Cek Content-Length: jika besar, tandai large file ──
                    cl_header = resp.headers.get("Content-Length", "")
                    if cl_header.isdigit() and int(cl_header) > LARGE_FILE_THRESHOLD:
                        result["reachable"] = True
                        result["is_large_file"] = True
                        result["error_category"] = None
                        result["error"] = (
                            f"File besar ({int(cl_header)//1024} KB), hanya header diambil"
                        )
                        return result

                    result["reachable"] = True

                    # ────────────────────────────────────────────
                    # FASE 3: Baca body dengan strategi SANDWICH
                    # - Ambil HEAD_READ_BYTES pertama (16 KB) untuk <head>/<header>
                    # - Ambil TAIL_READ_BYTES terakhir (8 KB) untuk <footer>
                    # - Tengah halaman dibuang — hemat bandwidth tapi tetap deteksi footer
                    # ────────────────────────────────────────────
                    html_content = ""
                    tail_content = ""
                    is_complete  = False

                    # Ambil Content-Length jika ada untuk optimasi sandwich
                    cl_val = resp.headers.get("Content-Length", "")
                    content_length_hint = int(cl_val) if cl_val.isdigit() else None

                    try:
                        body_bytes, is_complete = await _read_sandwich_body(
                            resp.content,
                            head_bytes=HEAD_READ_BYTES,
                            tail_bytes=TAIL_READ_BYTES,
                            timeout_sec=TIMEOUT_BODY_READ,
                            content_length=content_length_hint,
                        )

                        # Decode dengan toleransi error encoding
                        try:
                            raw_combined = body_bytes.decode("utf-8", errors="replace")
                        except Exception:
                            raw_combined = body_bytes.decode("latin-1", errors="replace")

                        # Pisahkan head dan tail berdasarkan separator sandwich
                        SEPARATOR = "<!-- [LinkScanner: konten tengah dilewati] -->"
                        if SEPARATOR in raw_combined:
                            parts = raw_combined.split(SEPARATOR, 1)
                            html_content = parts[0]   # HEAD: untuk parse <head>/<header>
                            tail_content = parts[1]   # TAIL: untuk parse <footer>
                            result["scan_strategy"] = "sandwich (head+tail)"
                        else:
                            # Halaman kecil — seluruh body sudah terbaca
                            html_content = raw_combined
                            tail_content = ""
                            result["scan_strategy"] = "full" if is_complete else "head_only"

                        read_info = f"{'penuh' if is_complete else 'sandwich'}: head={len(html_content)//1024}KB"
                        if tail_content:
                            read_info += f" + tail={len(tail_content)//1024}KB"
                        print(
                            f"{Fore.CYAN}  [SCAN] Strategi baca {read_info} "
                            f"{'✅ lengkap' if is_complete else '📋 parsial'}{Style.RESET_ALL}"
                        )

                    except asyncio.TimeoutError:
                        # Header OK tapi body timeout total — tetap reachable=True
                        print(
                            f"{Fore.YELLOW}  [WARNING] Body timeout, tetapi header OK "
                            f"- lanjut scan parsial: {url[:55]}{Style.RESET_ALL}"
                        )
                        result["error_category"] = "Partial Content (Timeout on Body)"
                        result["error"] = (
                            "Timeout saat membaca body, hanya header yang tersedia"
                        )

                    # ── Platform fingerprinting DULU (sebelum analyze_html) ──
                    # Wajib dilakukan sebelum analisis agar hasil fingerprint bisa
                    # digunakan untuk suppress false positive spesifik platform.
                    # Contoh: document.write() di OJS adalah normal, bukan serangan.
                    if html_content and resp.status in (200, 206):
                        fp_headers = {
                            "Server":       result.get("server_header", ""),
                            "X-Powered-By": resp.headers.get("X-Powered-By", ""),
                            "Set-Cookie":   resp.headers.get("Set-Cookie", ""),
                            "X-Powered-By-detail": resp.headers.get("X-Powered-By", ""),
                        }
                        detected_platforms = fingerprint_platform(
                            html          = html_content,
                            url           = url,
                            server_header = result.get("server_header", ""),
                            all_headers   = fp_headers,
                        )
                        result["platforms"] = detected_platforms
                        result["platform_summary"] = format_platform_line(detected_platforms)

                        # ── Analisis HTML dengan strategi sandwich + platform context ──
                        analysis = analyze_html(
                            html_content,
                            url,
                            external_whitelist,
                            tail_html = tail_content,    # potongan akhir untuk footer
                            platforms = detected_platforms,  # untuk suppress false positive
                        )
                        result["anomalies"]       = analysis["anomalies"]
                        result["anomaly_count"]   = analysis["anomaly_count"]
                        result["has_critical"]    = analysis["has_critical"]
                        result["footer_coverage"] = analysis.get("footer_coverage", "unknown")

                    return result  # ← Keluar dari loop attempt (berhasil atau parsial)

            # ────────────────────────────────────────────
            # PENANGANAN ERROR PER FASE
            # ────────────────────────────────────────────
            except aiohttp.TooManyRedirects:
                last_exception = Exception("Too many redirects")
                result["error_category"] = "Too Many Redirects"
                break  # Tidak ada gunanya retry

            except aiohttp.ClientSSLError as e:
                # SSL error di attempt 1 → attempt 2 pakai ssl=False
                last_exception = e
                result["error_category"] = "SSL Certificate Invalid"
                continue  # Coba lagi dengan ssl=False

            except aiohttp.ClientConnectorError as e:
                # Gagal di fase Connect (TCP handshake)
                last_exception = e
                cat = categorize_error(e, url)

                if not header_received:
                    # Belum dapat header sama sekali → Network Unreachable
                    result["error_category"] = "Network Unreachable"
                else:
                    result["error_category"] = cat

                if "DNS" in cat:
                    break  # DNS tidak akan berubah walau retry

                # Lanjut ke attempt 2 (dengan ssl=False dan UA berbeda)
                continue

            except asyncio.TimeoutError as e:
                last_exception = e
                if not header_received:
                    # Timeout sebelum header diterima
                    result["error_category"] = "Server Unresponsive (No Header)"
                else:
                    # Timeout tapi header sudah ada — harusnya sudah di-handle
                    # di blok _read_partial_body, ini hanya fallback
                    result["error_category"] = "Partial Content (Timeout on Body)"
                    result["reachable"] = True
                    result["error"] = (
                        "Timeout saat membaca body, hanya header dan 16KB pertama yang diambil"
                    )
                    return result  # Header sudah ada, kembalikan hasil parsial

                # Lanjut ke attempt berikutnya
                continue

            except Exception as e:
                last_exception = e
                result["error_category"] = categorize_error(e, url)
                continue

        # ────────────────────────────────────────────
        # Semua attempt habis tanpa hasil yang reachable
        # ────────────────────────────────────────────
        if not result["reachable"]:
            # Fallback HEAD: coba sekali lagi hanya HEAD untuk konfirmasi server hidup
            print(
                f"{Fore.YELLOW}  [FALLBACK] GET gagal, mencoba HEAD ke {url[:60]}...{Style.RESET_ALL}"
            )
            fallback_headers = {
                "User-Agent": UA_DESKTOP,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            }
            # Coba HEAD ke URL asli, lalu ke HTTP fallback jika ada
            urls_to_try_head = [url]
            if http_fallback_url and http_fallback_url not in urls_to_try_head:
                urls_to_try_head.append(http_fallback_url)

            head_ok = False
            for head_url in urls_to_try_head:
                status, cl, ct, srv = await _try_head_request(
                    session, head_url, fallback_headers, ssl_param=False
                )
                if status is not None and status < 500:
                    head_ok = True
                    break  # Berhasil, gunakan hasil ini

            if head_ok:
                # Server hidup! Tandai reachable meski body tidak bisa dibaca
                result["reachable"] = True
                result["status"] = status
                result["content_type"] = ct
                result["server_header"] = srv
                result["error_category"] = "Partial Content (Timeout on Body)"
                result["error"] = (
                    f"GET timeout, tapi HEAD berhasil via {head_url} - server hidup. "
                    "Hanya header yang tersedia untuk analisis."
                )
                print(
                    f"{Fore.GREEN}  [FALLBACK OK] HEAD berhasil (HTTP {status}) "
                    f"- server hidup: {head_url[:55]}{Style.RESET_ALL}"
                )
            else:
                # Benar-benar tidak bisa diakses
                result["error"] = (
                    str(last_exception)[:200]
                    if last_exception
                    else "Tidak dapat terhubung setelah 2 attempt + 1 HEAD fallback"
                )
                if not result["error_category"]:
                    result["error_category"] = (
                        categorize_error(last_exception, url)
                        if last_exception
                        else "Unknown"
                    )

    return result