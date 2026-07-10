"""
fingerprint.py - Deteksi CMS, platform, dan versi dari HTML dan HTTP headers.

Platform yang dideteksi:
    OJS 2.x/3.x, WordPress, Drupal, Joomla, Laravel, CodeIgniter,
    Moodle, DSpace, SLiMS, TYPO3, PrestaShop, Magento,
    Apache, Nginx, IIS, PHP (dari Server/X-Powered-By header).

Output digunakan untuk:
    - Baris PLATFORM di output X-Ray terminal
    - Kolom platform + versi di CSV/JSON laporan
    - Suppress false positive anomali yang normal untuk platform tertentu
"""

import re


FINGERPRINT_RULES = [

    # ── OPEN JOURNAL SYSTEM (OJS) ──────────────────────────────────
    {
        "name": "OJS",
        "fullname": "Open Journal Systems (PKP)",
        "category": "journal",
        "checks": [
            ("html",   re.compile(r'<meta[^>]+content=["\'][^"\']*Open\s+Journal\s+System', re.IGNORECASE)),
            ("html",   re.compile(r'pkp\.org|publicknowledgeproject\.org', re.IGNORECASE)),
            ("html",   re.compile(r'class=["\'][^"\']*pkp_|id=["\'][^"\']*pkp_', re.IGNORECASE)),
            ("html",   re.compile(r'\/templates\/frontend\/', re.IGNORECASE)),
            ("html",   re.compile(r'\/plugins\/generic\/|plugins\/blocks\/', re.IGNORECASE)),
            ("html",   re.compile(r'jquery\.tag-it|jquery\.pkp', re.IGNORECASE)),
            ("url",    re.compile(r'index\.php\/[a-z]+\/(article|issue|about|login|search)', re.IGNORECASE)),
        ],
        "version": [
            ("html",   re.compile(r'Open\s+Journal\s+Systems\s+([\d.]+)', re.IGNORECASE)),
            ("html",   re.compile(r'<meta[^>]+content=["\']OJS\s+([\d.]+)', re.IGNORECASE)),
            ("html",   re.compile(r'\/cache\/t_compile\/[a-z0-9]+\/([\d.]+)\/', re.IGNORECASE)),
            # OJS 3.x biasanya expose versi di meta generator
            ("html",   re.compile(r'generator.*?OJS/([\d.]+)', re.IGNORECASE)),
        ],
        # Anomali yang FALSE POSITIVE di OJS (sah dipakai OJS secara internal)
        "false_positives": [
            "document.write() injection",
            "unescape() obfuscation detected",
        ],
    },

    # ── WORDPRESS ──────────────────────────────────────────────────
    {
        "name": "WordPress",
        "fullname": "WordPress CMS",
        "category": "cms",
        "checks": [
            ("html",   re.compile(r'<meta[^>]+content=["\']WordPress', re.IGNORECASE)),
            ("html",   re.compile(r'\/wp-content\/|\/wp-includes\/', re.IGNORECASE)),
            ("html",   re.compile(r'wp-block-|wp-embed|woocommerce', re.IGNORECASE)),
        ],
        "version": [
            ("html",   re.compile(r'<meta[^>]+content=["\']WordPress\s+([\d.]+)', re.IGNORECASE)),
            ("html",   re.compile(r'\?ver=([\d.]+)["\'].*wp-(?:content|includes)', re.IGNORECASE)),
        ],
        "false_positives": [],
    },

    # ── DRUPAL ─────────────────────────────────────────────────────
    {
        "name": "Drupal",
        "fullname": "Drupal CMS",
        "category": "cms",
        "checks": [
            ("html",   re.compile(r'<meta[^>]+content=["\']Drupal', re.IGNORECASE)),
            ("html",   re.compile(r'\/sites\/default\/files\/|Drupal\.settings', re.IGNORECASE)),
            ("header", re.compile(r'X-Drupal|X-Generator.*Drupal', re.IGNORECASE)),
        ],
        "version": [
            ("html",   re.compile(r'Drupal\s+([\d.]+)', re.IGNORECASE)),
        ],
        "false_positives": [],
    },

    # ── JOOMLA ─────────────────────────────────────────────────────
    {
        "name": "Joomla",
        "fullname": "Joomla CMS",
        "category": "cms",
        "checks": [
            ("html",   re.compile(r'<meta[^>]+content=["\']Joomla', re.IGNORECASE)),
            ("html",   re.compile(r'\/components\/com_|\/modules\/mod_', re.IGNORECASE)),
        ],
        "version": [
            ("html",   re.compile(r'Joomla!?\s+([\d.]+)', re.IGNORECASE)),
        ],
        "false_positives": [],
    },

    # ── MOODLE ─────────────────────────────────────────────────────
    {
        "name": "Moodle",
        "fullname": "Moodle LMS",
        "category": "lms",
        "checks": [
            ("html",   re.compile(r'<meta[^>]+content=["\']Moodle', re.IGNORECASE)),
            ("html",   re.compile(r'M\.cfg|M\.yui|moodle\.js', re.IGNORECASE)),
            ("html",   re.compile(r'\/theme\/.*\/styles\.php', re.IGNORECASE)),
        ],
        "version": [
            ("html",   re.compile(r'"release"\s*:\s*"([\d.]+)', re.IGNORECASE)),
            ("html",   re.compile(r'Moodle\s+([\d.]+)', re.IGNORECASE)),
        ],
        "false_positives": ["document.write() injection"],
    },

    # ── DSPACE ─────────────────────────────────────────────────────
    {
        "name": "DSpace",
        "fullname": "DSpace Repository",
        "category": "repository",
        "checks": [
            ("html",   re.compile(r'DSpace|dspace', re.IGNORECASE)),
            ("html",   re.compile(r'xmlui|jspui|\/handle\/\d+\/\d+', re.IGNORECASE)),
        ],
        "version": [
            ("html",   re.compile(r'DSpace\s+([\d.]+)', re.IGNORECASE)),
        ],
        "false_positives": [],
    },

    # ── SLIMS ──────────────────────────────────────────────────────
    {
        "name": "SLiMS",
        "fullname": "SLiMS (Senayan Library Management System)",
        "category": "library",
        "checks": [
            ("html",   re.compile(r'SLiMS|slims\.web\.id|senayan', re.IGNORECASE)),
        ],
        "version": [
            ("html",   re.compile(r'SLiMS\s+([\d.]+)', re.IGNORECASE)),
        ],
        "false_positives": [],
    },

    # ── LARAVEL ────────────────────────────────────────────────────
    {
        "name": "Laravel",
        "fullname": "Laravel PHP Framework",
        "category": "framework",
        "checks": [
            ("html",   re.compile(r'laravel_session|XSRF-TOKEN', re.IGNORECASE)),
            ("html",   re.compile(r'<meta[^>]+name=["\']csrf-token["\']', re.IGNORECASE)),
            ("header", re.compile(r'Set-Cookie.*laravel_session', re.IGNORECASE)),
        ],
        "version": [
            ("html",   re.compile(r'Laravel\s+v?([\d.]+)', re.IGNORECASE)),
        ],
        "false_positives": [],
    },

    # ── CODEIGNITER ────────────────────────────────────────────────
    {
        "name": "CodeIgniter",
        "fullname": "CodeIgniter PHP Framework",
        "category": "framework",
        "checks": [
            ("html",   re.compile(r'ci_session|CodeIgniter', re.IGNORECASE)),
        ],
        "version": [
            ("html",   re.compile(r'CodeIgniter\s+v?([\d.]+)', re.IGNORECASE)),
        ],
        "false_positives": [],
    },

    # ── TYPO3 ──────────────────────────────────────────────────────
    {
        "name": "TYPO3",
        "fullname": "TYPO3 CMS",
        "category": "cms",
        "checks": [
            ("html",   re.compile(r'\/typo3\/|typo3conf\/', re.IGNORECASE)),
            ("header", re.compile(r'X-TYPO3-Parsetime', re.IGNORECASE)),
        ],
        "version": [
            ("html",   re.compile(r'TYPO3\s+CMS\s+([\d.]+)', re.IGNORECASE)),
        ],
        "false_positives": [],
    },

    # ── WEB SERVER dari Server header ──────────────────────────────
    {
        "name": "Apache",
        "fullname": "Apache HTTP Server",
        "category": "webserver",
        "checks": [("server", re.compile(r'\bApache\b', re.IGNORECASE))],
        "version": [("server", re.compile(r'Apache\/([\d.]+)', re.IGNORECASE))],
        "false_positives": [],
    },
    {
        "name": "Nginx",
        "fullname": "Nginx Web Server",
        "category": "webserver",
        "checks": [("server", re.compile(r'\bnginx\b', re.IGNORECASE))],
        "version": [("server", re.compile(r'nginx\/([\d.]+)', re.IGNORECASE))],
        "false_positives": [],
    },
    {
        "name": "IIS",
        "fullname": "Microsoft IIS",
        "category": "webserver",
        "checks": [("server", re.compile(r'Microsoft-IIS', re.IGNORECASE))],
        "version": [("server", re.compile(r'Microsoft-IIS\/([\d.]+)', re.IGNORECASE))],
        "false_positives": [],
    },

    # ── PHP dari X-Powered-By ──────────────────────────────────────
    {
        "name": "PHP",
        "fullname": "PHP Server-side Language",
        "category": "language",
        "checks": [
            ("server", re.compile(r'PHP\/', re.IGNORECASE)),
            ("header", re.compile(r'X-Powered-By.*PHP', re.IGNORECASE)),
        ],
        "version": [
            ("server", re.compile(r'PHP\/([\d.]+)', re.IGNORECASE)),
            ("header", re.compile(r'X-Powered-By:\s*PHP\/([\d.]+)', re.IGNORECASE)),
        ],
        "false_positives": [],
    },
]


# ─────────────────────────────────────────────────────────────────────
# FUNGSI UTAMA
# ─────────────────────────────────────────────────────────────────────

def fingerprint_platform(
    html: str,
    url: str,
    server_header: str = "",
    all_headers: dict = None,
) -> list[dict]:
    """
    Deteksi CMS/platform dari HTML, URL, dan HTTP headers.

    Returns:
        List dict, setiap item: {name, fullname, category, version, confidence, false_positives}
        Diurutkan: confirmed -> likely -> possible.
        Webserver diletakkan terakhir (paling tidak penting untuk security).
    """
    if all_headers is None:
        all_headers = {}

    header_str = "\n".join(f"{k}: {v}" for k, v in all_headers.items())
    detected   = []

    for rule in FINGERPRINT_RULES:
        matched = 0
        total   = len(rule["checks"])

        for source, pattern in rule["checks"]:
            if source == "html"   and html         and pattern.search(html):         matched += 1
            elif source == "server" and server_header and pattern.search(server_header): matched += 1
            elif source == "header" and header_str    and pattern.search(header_str):    matched += 1
            elif source == "url"    and url           and pattern.search(url):           matched += 1

        if matched == 0:
            continue

        ratio = matched / total
        if ratio >= 0.6 or matched >= 2:
            confidence = "confirmed"
        elif matched >= 1:
            confidence = "likely"
        else:
            confidence = "possible"

        # Ekstrak versi
        version = "unknown"
        for vsource, vpat in rule.get("version", []):
            vtarget = (html if vsource == "html" else
                       server_header if vsource == "server" else header_str)
            if vtarget:
                m = vpat.search(vtarget)
                if m:
                    version = m.group(1).strip()
                    break

        detected.append({
            "name":            rule["name"],
            "fullname":        rule["fullname"],
            "category":        rule["category"],
            "version":         version,
            "confidence":      confidence,
            "false_positives": rule.get("false_positives", []),
        })

    # Sort: confirmed dulu, webserver/language terakhir
    priority = {"confirmed": 0, "likely": 1, "possible": 2}
    cat_prio  = {"webserver": 10, "language": 11}
    detected.sort(key=lambda x: (cat_prio.get(x["category"], 0), priority.get(x["confidence"], 3)))

    return detected


def collect_false_positives(platforms: list[dict]) -> set[str]:
    """
    Kumpulkan semua label anomali yang merupakan false positive
    dari semua platform yang terdeteksi.

    Digunakan scanner untuk menyaring anomali yang sebenarnya sah.

    Returns:
        Set of string label anomali yang harus di-suppress.
    """
    fp_set = set()
    for p in platforms:
        for fp in p.get("false_positives", []):
            fp_set.add(fp)
    return fp_set


def format_platform_line(platforms: list[dict]) -> str:
    """
    Format ringkasan platform untuk output X-Ray (plain text, no emoji).

    Contoh output:
        OJS/3.3.0 [CONFIRMED] | Apache/2.4.54 [CONFIRMED] | PHP/7.4.30 [LIKELY]

    Returns:
        String ringkasan satu baris.
    """
    if not platforms:
        return "UNKNOWN"

    parts = []
    for p in platforms:
        ver  = p["version"] if p["version"] != "unknown" else "?"
        conf = p["confidence"].upper()
        parts.append(f"{p['name']}/{ver} [{conf}]")

    return " | ".join(parts)