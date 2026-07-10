"""
loader.py - Modul untuk memuat dan memvalidasi daftar URL dari file input.
"""

import os
import re
from urllib.parse import urlparse
from colorama import Fore, Style


def load_urls(filepath: str) -> list[str]:
    """
    Memuat daftar URL dari file teks.
    Setiap baris dianggap satu URL. Baris kosong dan komentar (#) diabaikan.

    Args:
        filepath: Path ke file yang berisi daftar URL.

    Returns:
        List URL yang sudah dibersihkan dan divalidasi.
    """
    if not os.path.exists(filepath):
        print(f"{Fore.RED}[ERROR] File tidak ditemukan: {filepath}{Style.RESET_ALL}")
        raise FileNotFoundError(f"File tidak ditemukan: {filepath}")

    raw_lines = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        raw_lines = f.readlines()

    urls = []
    skipped = 0

    for i, line in enumerate(raw_lines, start=1):
        line = line.strip()

        # Lewati baris kosong atau komentar
        if not line or line.startswith("#"):
            skipped += 1
            continue

        # Tambahkan schema https:// jika tidak ada schema sama sekali
        if not line.startswith(("http://", "https://")):
            line = "https://" + line

        # Validasi format URL dasar menggunakan urlparse
        parsed = urlparse(line)
        if not parsed.netloc:
            print(f"{Fore.YELLOW}[WARN] Baris {i} bukan URL valid, dilewati: {line}{Style.RESET_ALL}")
            skipped += 1
            continue

        urls.append(line)

    # Hapus duplikat sambil mempertahankan urutan
    seen = set()
    unique_urls = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            unique_urls.append(u)

    duplicates = len(urls) - len(unique_urls)

    print(f"{Fore.CYAN}[LOADER] Total baris dibaca    : {len(raw_lines)}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}[LOADER] URL valid ditemukan   : {len(unique_urls)}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}[LOADER] Baris dilewati        : {skipped}{Style.RESET_ALL}")
    if duplicates:
        print(f"{Fore.YELLOW}[LOADER] Duplikat dihapus      : {duplicates}{Style.RESET_ALL}")

    return unique_urls


def is_large_file_url(url: str) -> bool:
    """
    Mendeteksi apakah URL kemungkinan mengarah ke file besar (PDF, ZIP, dll).
    Jika iya, scanner akan melewati body dan hanya baca header HTTP.

    Args:
        url: URL yang akan diperiksa.

    Returns:
        True jika URL terdeteksi mengarah ke file besar.
    """
    # Ekstensi file yang dianggap 'besar' dan tidak perlu di-scan body-nya
    large_file_extensions = (
        ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz",
        ".exe", ".msi", ".dmg", ".iso", ".mp4", ".mp3",
        ".avi", ".mov", ".mkv", ".doc", ".docx", ".xls",
        ".xlsx", ".ppt", ".pptx", ".apk", ".deb", ".rpm"
    )
    url_lower = url.lower().split("?")[0]  # Abaikan query string saat cek ekstensi
    return url_lower.endswith(large_file_extensions)
