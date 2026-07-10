#!/usr/bin/env python3
"""
main.py - Entry point utama untuk LinkScanner.
Tool scanning URL untuk mendeteksi anomali, injeksi berbahaya, dan konten Judol.

Cara menjalankan:
    python main.py -f links.txt
    python main.py -f links.txt --telegram --bot-token "123:ABC" --chat-id "456"
    python main.py -f links.txt --dry-run
    python main.py -f links.txt --concurrency 30 --output results/

Contoh dengan .env:
    # Buat file .env berisi TELEGRAM_BOT_TOKEN dan TELEGRAM_CHAT_ID
    python main.py -f links.txt --telegram
"""

import argparse
import asyncio
import os
import sys
import time
from datetime import datetime

import aiohttp
from aiohttp import TCPConnector
from colorama import Fore, Style, init as colorama_init
from dotenv import load_dotenv
from tqdm.asyncio import tqdm as async_tqdm
from tqdm import tqdm

# Import modul lokal
from modules.loader import load_urls, is_large_file_url
from modules.scanner import scan_url
from modules.reporter import generate_summary, save_json_report, save_csv_report, format_telegram_message
from modules.telegram_sender import send_telegram_message, send_telegram_file, validate_telegram_config

# Inisialisasi colorama untuk dukungan warna di Windows
colorama_init(autoreset=True)

# Muat variabel dari file .env jika ada
load_dotenv()

# ─────────────────────────────────────────────
# WHITELIST DOMAIN EKSTERNAL YANG AMAN
# Domain CDN, analytics, dan library umum yang tidak perlu di-flag
# ─────────────────────────────────────────────
SAFE_EXTERNAL_DOMAINS = [
    "googleapis.com", "gstatic.com", "google.com",
    "cloudflare.com", "cdnjs.cloudflare.com",
    "jquery.com", "bootstrapcdn.com",
    "fontawesome.com", "fonts.googleapis.com",
    "facebook.net", "facebook.com",
    "twitter.com", "twimg.com",
    "jsdelivr.net", "unpkg.com",
    "gtm.js", "googletagmanager.com",
    "google-analytics.com", "analytics.google.com",
    "youtube.com", "ytimg.com",
]


def print_banner():
    """Banner X-Ray style — plain text, no emoji, terminal recon aesthetic."""
    C = Fore.CYAN
    W = Fore.WHITE
    D = Style.RESET_ALL
    SEP = "=" * 68
    print(f"\n{C}{SEP}{D}")
    print(f"{C}  LINKSCANNER v2.0  |  Web Anomaly & Injection Detector{D}")
    print(f"{C}  Engine: Sandwich Reader + Platform Fingerprint + Footer X-Ray{D}")
    print(f"{C}  Targets: XSS | SQLi | Judol | Hidden Iframe | SEO Poison | RCE{D}")
    print(f"{C}{SEP}{D}\n")


def print_result(result: dict, idx: int, total: int):
    """
    Output X-Ray style per URL — plain text, no emoji, information-dense.
    Format meniru gaya output nikto / nmap / sqlmap di Kali Linux.

    Layout:
        [NNNN/TTTT] STATUS  HTTP/XXX  url
                    PLATFORM : OJS/3.3.0 [CONFIRMED] | Apache/2.4 [CONFIRMED]
                    FOOTER   : covered (sandwich) / not-covered / tail-only
                    [SEV] TYPE : label
                              > snippet
    """
    R = Fore.RED
    G = Fore.GREEN
    Y = Fore.YELLOW
    B = Fore.BLUE
    C = Fore.CYAN
    W = Fore.WHITE
    D = Style.RESET_ALL

    url            = result.get("url", "")
    reachable      = result.get("reachable", False)
    status         = result.get("status", "-")
    anomaly_count  = result.get("anomaly_count", 0)
    has_critical   = result.get("has_critical", False)
    error_cat      = result.get("error_category", "")
    attempts       = result.get("attempts", 1)
    platform_str   = result.get("platform_summary", "N/A")
    footer_cov     = result.get("footer_coverage", "none")
    scan_strat     = result.get("scan_strategy", "")
    error_detail   = result.get("error", "") or ""

    num  = f"[{idx:>4}/{total}]"
    http = f"HTTP/{status}" if status not in (None, "-", "") else "HTTP/-"

    # ── Tentukan status label dan warna ──
    if not reachable:
        status_lbl = "UNREACHABLE"
        col        = R
    elif has_critical:
        status_lbl = "CRITICAL   "
        col        = R
    elif anomaly_count > 0:
        status_lbl = "WARNING    "
        col        = Y
    else:
        status_lbl = "CLEAN      "
        col        = G

    # ── Baris utama ──
    url_display = url if len(url) <= 70 else url[:67] + "..."
    print(f"{col}{num} {status_lbl}  {http}  {url_display}{D}")

    # ── Platform (hanya jika berhasil di-scan) ──
    if reachable and platform_str and platform_str != "N/A":
        print(f"           PLATFORM : {C}{platform_str}{D}")

    # ── Footer coverage ──
    if reachable:
        fc_map = {
            "full":      f"{G}covered (full parse){D}",
            "tail_only": f"{Y}covered (tail only){D}",
            "sandwich (head+tail)": f"{C}covered (sandwich head+tail){D}",
            "none":      f"{R}NOT COVERED -- footer may be missed{D}",
        }
        fc_label = fc_map.get(footer_cov, f"{Y}{footer_cov}{D}")
        strat_tag = f"  [strategy: {scan_strat}]" if scan_strat and scan_strat != "none" else ""
        print(f"           FOOTER   : {fc_label}{strat_tag}")

    # ── Error detail (jika tidak reachable) ──
    if not reachable:
        print(f"           REASON   : {R}{error_cat}{D}")
        if error_detail and error_detail != error_cat:
            print(f"           DETAIL   : {error_detail[:100]}")

    # ── Daftar anomali ──
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    anomalies = sorted(
        result.get("anomalies", []),
        key=lambda a: sev_order.get(a.get("severity", "INFO"), 5)
    )
    for a in anomalies:
        sev     = a.get("severity", "?")
        atype   = a.get("type", "?")
        label   = a.get("label", "")[:80]
        snippet = a.get("snippet", "")
        loc     = a.get("location", "")

        if sev == "INFO":
            # Anomali yang di-suppress — tampilkan lebih redup
            print(f"           [{B}INFO{D}] {atype} : {label}")
            continue

        sev_col = R if sev in ("CRITICAL", "HIGH") else (Y if sev == "MEDIUM" else W)
        print(f"           [{sev_col}{sev:<8}{D}] {C}{atype}{D} : {label}")
        if loc:
            print(f"                      LOC     : {loc}")
        if snippet:
            # Tampilkan snippet maksimal 2 baris @ 90 karakter
            snip_clean = snippet.replace("\n", " ").replace("\t", " ")
            snip_clean = " ".join(snip_clean.split())  # normalize whitespace
            for line_chunk in [snip_clean[i:i+90] for i in range(0, min(len(snip_clean), 180), 90)]:
                print(f"                      SNIPPET : {line_chunk}")

    # ── Retry info ──
    if attempts > 1 and reachable:
        print(f"           ATTEMPTS : {attempts} (berhasil setelah retry)")
    elif attempts > 1 and not reachable:
        print(f"           ATTEMPTS : {attempts} (semua attempt gagal)")

    # ── Separator antar URL ──
    print(f"           {'-' * 65}")


async def run_scanner(
    urls: list[str],
    max_concurrency: int = 50,
    dry_run: bool = False,
    output_dir: str = "results",
) -> list[dict]:
    """
    Fungsi utama yang menjalankan scanning semua URL secara async.

    Args:
        urls: List URL yang akan di-scan.
        max_concurrency: Jumlah request bersamaan maksimal.
        dry_run: Mode simulasi tanpa request nyata.
        output_dir: Folder output untuk laporan.

    Returns:
        List hasil scan semua URL.
    """
    total = len(urls)
    results = []

    # Semaphore untuk membatasi jumlah request bersamaan
    semaphore = asyncio.Semaphore(max_concurrency)

    # Konfigurasi TCPConnector (dioptimasi untuk scan banyak domain berbeda):
    # - limit=0          : Unlimited total koneksi — semaphore yang mengatur batas atas
    # - limit_per_host=20: Maks 20 koneksi ke domain yang sama (penting untuk *.ppj.unp.ac.id)
    #                      mencegah server kampus/shared hosting menganggap kita DDoS
    # - ttl_dns_cache=300: Cache DNS 5 menit — kurangi overhead resolusi berulang
    # - enable_cleanup_closed=True: Aktif membersihkan koneksi zombie (cegah kebocoran)
    # - force_close=True : Tutup koneksi setelah selesai — cocok untuk banyak host berbeda
    #                      karena kita tidak mengandalkan HTTP keep-alive lintas host
    connector = TCPConnector(
        limit=0,
        limit_per_host=20,
        ttl_dns_cache=300,
        enable_cleanup_closed=True,
        force_close=True,             # Tutup koneksi setelah selesai (tidak pakai keep-alive)
    )

    # Headers default level session (minimal — detail headers diatur per-request di scanner.py)
    default_headers = {
        "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
    }

    # Timeout session dibiarkan None — setiap request mengatur timeout-nya sendiri
    # via phased timeout di scanner.py (connect=10s, header=15s, body=20s)
    session_timeout = aiohttp.ClientTimeout(total=None)

    print(f"\n{Fore.BLUE}[SCANNER] Starting scan of {total} URL dengan konkurensi {max_concurrency}...{Style.RESET_ALL}")
    if dry_run:
        print(f"{Fore.YELLOW}[SCANNER] DRY-RUN MODE ACTIVE -- no real requests will be sent.{Style.RESET_ALL}")

    print()  # Baris kosong sebelum progress

    # Jalankan semua scanning secara concurrent menggunakan gather
    async with aiohttp.ClientSession(
        connector=connector,
        timeout=session_timeout,
        headers=default_headers,
    ) as session:

        # Buat semua task async
        async def scan_and_collect(url: str, idx: int) -> dict:
            """Wrapper untuk scan satu URL dan langsung print hasilnya."""
            large_file = is_large_file_url(url)
            result = await scan_url(
                url=url,
                session=session,
                semaphore=semaphore,
                is_large_file=large_file,
                dry_run=dry_run,
                external_whitelist=SAFE_EXTERNAL_DOMAINS,
            )
            # Print hasil langsung saat selesai (real-time output)
            print_result(result, idx, total)
            return result

        # Gunakan tqdm untuk progress bar
        tasks = [scan_and_collect(url, i + 1) for i, url in enumerate(urls)]

        # Jalankan semua task dan tampilkan progress bar
        with tqdm(
            total=total,
            desc="Progress",
            unit="URL",
            bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}]",
            dynamic_ncols=True,
            file=sys.stdout,
            position=0,
            leave=True,
        ) as pbar:
            # Kumpulkan hasil dengan update progress bar setiap selesai
            async def task_with_progress(coro):
                result = await coro
                pbar.update(1)
                return result

            results = await asyncio.gather(
                *[task_with_progress(t) for t in tasks],
                return_exceptions=False  # Exception akan muncul langsung
            )

    return list(results)


def print_final_summary(summary: dict):
    """
    Ringkasan akhir gaya terminal recon tools (nikto/wfuzz style).
    Plain text, no emoji, kolom rata, info padat.
    """
    D   = Style.RESET_ALL
    C   = Fore.CYAN
    R   = Fore.RED
    G   = Fore.GREEN
    Y   = Fore.YELLOW
    W   = Fore.WHITE
    SEP = "-" * 68

    ts          = summary.get("scan_timestamp", "N/A")
    total       = summary.get("total_urls", 0)
    reachable   = summary.get("total_reachable", 0)
    unreachable = summary.get("total_unreachable", 0)
    n_anom      = summary.get("total_with_anomalies", 0)
    n_crit      = summary.get("total_critical", 0)
    n_clean     = summary.get("clean_urls_count", 0)

    print(f"\n{C}{SEP}{D}")
    print(f"{C}  SCAN SUMMARY  |  {ts}{D}")
    print(f"{C}{SEP}{D}")
    print(f"  {'Total URLs scanned':<30}: {W}{total}{D}")
    print(f"  {'Reachable':<30}: {G}{reachable}{D}")
    print(f"  {'Unreachable':<30}: {R}{unreachable}{D}")
    print(f"  {'Clean (no anomaly)':<30}: {G}{n_clean}{D}")
    print(f"  {'With anomalies':<30}: {Y}{n_anom}{D}")
    print(f"  {'CRITICAL severity':<30}: {R}{n_crit}{D}")

    # Connection error breakdown
    err_bd = summary.get("error_breakdown", {})
    if err_bd:
        print(f"\n{SEP}")
        print(f"  CONNECTION ERRORS")
        print(f"{SEP}")
        for cat, count in sorted(err_bd.items(), key=lambda x: -x[1]):
            bar = "#" * min(count, 40)
            print(f"  {cat:<38}: {R}{count:>4}{D}  {bar}")

    # Anomaly type distribution
    anom_dist = summary.get("anomaly_type_distribution", {})
    if anom_dist:
        print(f"\n{SEP}")
        print(f"  ANOMALY TYPE DISTRIBUTION")
        print(f"{SEP}")
        for atype, count in sorted(anom_dist.items(), key=lambda x: -x[1]):
            bar = "#" * min(count, 40)
            print(f"  {atype:<38}: {Y}{count:>4}{D}  {bar}")

    # Top 5 highest-anomaly URLs
    top5 = summary.get("top_5_anomalous_urls", [])
    if top5:
        print(f"\n{SEP}")
        print(f"  TOP 5 TARGETS BY ANOMALY COUNT")
        print(f"{SEP}")
        for rank, item in enumerate(top5, 1):
            crit_flag = "[CRITICAL]" if item.get("has_critical") else "[WARNING] "
            col       = R if item.get("has_critical") else Y
            n         = item["anomaly_count"]
            url       = item["url"]
            print(f"  {rank}. {col}{crit_flag}{D} ({n:>2} anomalies)  {url}")
            for prev in item.get("anomaly_previews", [])[:3]:
                sev   = prev.get("severity", "")
                atype = prev.get("type", "")
                lbl   = prev.get("label", "")[:65]
                snip  = prev.get("snippet", "")[:80].replace("\n", " ")
                print(f"       [{sev:<8}] {atype:<28} : {lbl}")
                if snip:
                    print(f"              snippet : {snip}")

    print(f"\n{C}{SEP}{D}\n")


async def main():
    """Fungsi async utama — parsing argumen dan orkestrasi scanning."""
    parser = argparse.ArgumentParser(
        description="LinkScanner - Deteksi anomali, injeksi, dan konten berbahaya pada URL",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Contoh Penggunaan:
  # Scan dasar
  python main.py -f links.txt

  # Scan dengan laporan Telegram
  python main.py -f links.txt --telegram --bot-token "123:ABC" --chat-id "-1009876"

  # Scan dengan konfigurasi dari .env
  python main.py -f links.txt --telegram

  # Dry run (simulasi tanpa request nyata)
  python main.py -f links.txt --dry-run

  # Batasi konkurensi ke 30 request bersamaan
  python main.py -f links.txt --concurrency 30

  # Simpan hasil ke folder custom
  python main.py -f links.txt --output /tmp/scan_results/
        """
    )

    # ── Argumen wajib ──
    parser.add_argument(
        "-f", "--file",
        required=True,
        metavar="FILE",
        help="Path ke file teks berisi daftar URL (satu URL per baris)"
    )

    # ── Argumen opsional ──
    parser.add_argument(
        "--telegram",
        action="store_true",
        default=False,
        help="Kirim laporan ringkasan ke Telegram setelah scan selesai"
    )
    parser.add_argument(
        "--bot-token",
        default=os.getenv("TELEGRAM_BOT_TOKEN", ""),
        metavar="TOKEN",
        help="Token bot Telegram (atau set via env TELEGRAM_BOT_TOKEN)"
    )
    parser.add_argument(
        "--chat-id",
        default=os.getenv("TELEGRAM_CHAT_ID", ""),
        metavar="CHAT_ID",
        help="Chat ID Telegram tujuan (atau set via env TELEGRAM_CHAT_ID)"
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=int(os.getenv("MAX_CONCURRENCY", "50")),
        metavar="N",
        help="Jumlah request bersamaan maksimal (default: 50)"
    )
    parser.add_argument(
        "--output",
        default="results",
        metavar="DIR",
        help="Folder untuk menyimpan laporan JSON dan CSV (default: results/)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Mode simulasi: parsing dan validasi URL tanpa mengirim request nyata"
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        default=False,
        help="Jangan simpan laporan ke file lokal (hanya tampil di terminal)"
    )
    parser.add_argument(
        "--send-files",
        action="store_true",
        default=False,
        help="Kirim file laporan JSON dan CSV ke Telegram (butuh --telegram)"
    )

    args = parser.parse_args()

    # ── Tampilkan banner ──
    print_banner()

    # ── Validasi argumen Telegram ──
    use_telegram = args.telegram
    if use_telegram:
        if not args.bot_token:
            print(f"{Fore.RED}[ERROR] --bot-token required or set TELEGRAM_BOT_TOKEN in .env{Style.RESET_ALL}")
            sys.exit(1)
        if not args.chat_id:
            print(f"{Fore.RED}[ERROR] --chat-id required or set TELEGRAM_CHAT_ID in .env{Style.RESET_ALL}")
            sys.exit(1)

        # Validasi koneksi Telegram sebelum mulai scan
        print(f"{Fore.BLUE}[INIT] Validating Telegram connection...{Style.RESET_ALL}")
        valid = await validate_telegram_config(args.bot_token, args.chat_id)
        if not valid:
            print(f"{Fore.YELLOW}[WARN] Telegram validation failed. Report will not be sent.{Style.RESET_ALL}")
            use_telegram = False

    # ── Load URL dari file ──
    print(f"\n{Fore.BLUE}[INIT] Loading URLs from: {args.file}{Style.RESET_ALL}")
    try:
        urls = load_urls(args.file)
    except FileNotFoundError:
        sys.exit(1)

    if not urls:
        print(f"{Fore.RED}[ERROR] No valid URLs found in file.{Style.RESET_ALL}")
        sys.exit(1)

    # ── Konfirmasi sebelum mulai ──
    print(f"\n{Fore.CYAN}[READY] Queued {len(urls)} URL dengan konkurensi {args.concurrency}{Style.RESET_ALL}")
    if args.dry_run:
        print(f"{Fore.YELLOW}[READY] DRY-RUN: No real requests.{Style.RESET_ALL}")

    print(f"{Fore.BLUE}[READY] Starting in 2 seconds... (Ctrl+C to abort){Style.RESET_ALL}")
    await asyncio.sleep(2)

    # ── Jalankan Scanning ──
    start_time = time.time()
    results = await run_scanner(
        urls=urls,
        max_concurrency=args.concurrency,
        dry_run=args.dry_run,
        output_dir=args.output,
    )
    elapsed = time.time() - start_time

    print(f"\n{Fore.GREEN}[DONE] Scan completed in {elapsed:.1f} detik.{Style.RESET_ALL}")

    # ── Generate Summary ──
    summary = generate_summary(results)

    # ── Tampilkan Ringkasan di Terminal ──
    print_final_summary(summary)

    # ── Simpan Laporan Lokal ──
    json_path = None
    csv_path = None

    if not args.no_save and not args.dry_run:
        print(f"\n{Fore.BLUE}[SAVE] Writing report files...{Style.RESET_ALL}")
        json_path = save_json_report(results, args.output)
        csv_path = save_csv_report(results, args.output)
        print(f"{Fore.GREEN}[SAVE] JSON : {json_path}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[SAVE] CSV  : {csv_path}{Style.RESET_ALL}")

    # ── Kirim Laporan ke Telegram ──
    if use_telegram and not args.dry_run:
        print(f"\n{Fore.BLUE}[TELEGRAM] Sending report to Telegram...{Style.RESET_ALL}")

        # Format pesan ringkasan
        telegram_msg = format_telegram_message(summary)

        # Kirim pesan ringkasan
        await send_telegram_message(
            bot_token=args.bot_token,
            chat_id=args.chat_id,
            text=telegram_msg,
        )

        # Kirim file laporan jika diminta
        if args.send_files:
            if json_path and os.path.exists(json_path):
                await send_telegram_file(
                    bot_token=args.bot_token,
                    chat_id=args.chat_id,
                    filepath=json_path,
                    caption=f"[JSON] Report — {len(results)} URL | {datetime.now().strftime('%Y-%m-%d %H:%M')}"
                )
            if csv_path and os.path.exists(csv_path):
                await send_telegram_file(
                    bot_token=args.bot_token,
                    chat_id=args.chat_id,
                    filepath=csv_path,
                    caption=f"[CSV]  Report — Buka di Excel untuk analisis detail"
                )

    print(f"\n{Fore.CYAN}[DONE] All tasks completed.{Style.RESET_ALL}\n")


if __name__ == "__main__":
    # Jalankan event loop asyncio
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[INTERRUPT] Scan aborted by user.{Style.RESET_ALL}")
        sys.exit(0)