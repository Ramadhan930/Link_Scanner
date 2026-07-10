"""
reporter.py - Modul untuk membuat laporan hasil scanning dalam format JSON dan CSV.
"""

import csv
import json
import os
from collections import Counter
from datetime import datetime


def generate_summary(results: list[dict]) -> dict:
    """
    Membuat ringkasan statistik dari semua hasil scan.

    Args:
        results: List dictionary hasil scan per URL.

    Returns:
        Dictionary berisi ringkasan laporan.
    """
    total = len(results)
    reachable = [r for r in results if r.get("reachable")]
    unreachable = [r for r in results if not r.get("reachable")]
    with_anomalies = [r for r in results if r.get("anomaly_count", 0) > 0]
    with_critical = [r for r in results if r.get("has_critical", False)]

    # Hitung breakdown kategori error
    error_categories = Counter(
        r.get("error_category", "Unknown")
        for r in unreachable
        if r.get("error_category")
    )

    # Ambil 5 URL dengan anomali terbanyak
    top_anomalies = sorted(
        with_anomalies,
        key=lambda r: r.get("anomaly_count", 0),
        reverse=True
    )[:5]

    # Hitung jenis anomali paling sering ditemukan
    all_anomaly_types = []
    for r in with_anomalies:
        for a in r.get("anomalies", []):
            all_anomaly_types.append(a.get("type", "UNKNOWN"))
    anomaly_type_counter = Counter(all_anomaly_types)

    return {
        "scan_timestamp": datetime.now().isoformat(),
        "total_urls": total,
        "total_reachable": len(reachable),
        "total_unreachable": len(unreachable),
        "total_with_anomalies": len(with_anomalies),
        "total_critical": len(with_critical),
        "error_breakdown": dict(error_categories),
        "anomaly_type_distribution": dict(anomaly_type_counter),
        "top_5_anomalous_urls": [
            {
                "url": r["url"],
                "anomaly_count": r.get("anomaly_count", 0),
                "has_critical": r.get("has_critical", False),
                "anomaly_previews": [
                    {
                        "type": a.get("type"),
                        "label": a.get("label"),
                        "severity": a.get("severity"),
                        "snippet": a.get("snippet", "")[:100],
                    }
                    for a in r.get("anomalies", [])[:3]  # Maksimal 3 anomali per URL
                ]
            }
            for r in top_anomalies
        ],
        "clean_urls_count": len(reachable) - len(with_anomalies),
    }


def save_json_report(results: list[dict], output_dir: str = "results") -> str:
    """
    Menyimpan laporan lengkap dalam format JSON.

    Args:
        results: List hasil scan.
        output_dir: Folder tujuan penyimpanan.

    Returns:
        Path file laporan yang disimpan.
    """
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"scan_report_{timestamp}.json")

    summary = generate_summary(results)
    full_report = {
        "summary": summary,
        "detailed_results": results,
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(full_report, f, ensure_ascii=False, indent=2)

    return filepath


def save_csv_report(results: list[dict], output_dir: str = "results") -> str:
    """
    Menyimpan laporan dalam format CSV yang mudah dibuka di Excel.

    Args:
        results: List hasil scan.
        output_dir: Folder tujuan penyimpanan.

    Returns:
        Path file CSV yang disimpan.
    """
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"scan_report_{timestamp}.csv")

    fieldnames = [
        "url",
        "reachable",
        "status_code",
        "error_category",
        "error_detail",
        "anomaly_count",
        "has_critical",
        "anomaly_types",
        "anomaly_labels",
        "first_snippet",
        "content_type",
        "server_header",
        "attempts",
        "is_large_file",
    ]

    with open(filepath, "w", newline="", encoding="utf-8-sig") as f:  # utf-8-sig agar terbaca di Excel
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for r in results:
            anomalies = r.get("anomalies", [])
            row = {
                "url": r.get("url", ""),
                "reachable": "Ya" if r.get("reachable") else "Tidak",
                "status_code": r.get("status", ""),
                "error_category": r.get("error_category", ""),
                "error_detail": (r.get("error", "") or "")[:200],
                "anomaly_count": r.get("anomaly_count", 0),
                "has_critical": "Ya" if r.get("has_critical") else "Tidak",
                "anomaly_types": " | ".join(set(a.get("type", "") for a in anomalies)),
                "anomaly_labels": " | ".join(a.get("label", "") for a in anomalies[:3]),
                "first_snippet": (anomalies[0].get("snippet", "") if anomalies else "")[:150],
                "content_type": r.get("content_type", ""),
                "server_header": r.get("server_header", ""),
                "attempts": r.get("attempts", 1),
                "is_large_file": "Ya" if r.get("is_large_file") else "Tidak",
            }
            writer.writerow(row)

    return filepath


def format_telegram_message(summary: dict) -> str:
    """
    Memformat ringkasan laporan untuk dikirim ke Telegram.
    Menggunakan format Markdown yang didukung Telegram.

    Args:
        summary: Dictionary ringkasan dari generate_summary().

    Returns:
        String pesan terformat untuk Telegram.
    """
    ts = summary.get("scan_timestamp", "N/A")
    total = summary.get("total_urls", 0)
    reachable = summary.get("total_reachable", 0)
    unreachable = summary.get("total_unreachable", 0)
    with_anomalies = summary.get("total_with_anomalies", 0)
    critical = summary.get("total_critical", 0)
    clean = summary.get("clean_urls_count", 0)

    # ── Header ──
    lines = [
        "🔍 *LAPORAN SCAN LINK SELESAI*",
        f"📅 Waktu: `{ts}`",
        "─────────────────────────",
        "",
        "📊 *STATISTIK UMUM:*",
        f"• Total URL di-scan  : `{total}`",
        f"• ✅ Berhasil diakses : `{reachable}`",
        f"• ❌ Gagal diakses    : `{unreachable}`",
        f"• 🟢 Aman (clean)    : `{clean}`",
        f"• ⚠️ Anomali terdeteksi: `{with_anomalies}`",
        f"• 🚨 Kritis (CRITICAL): `{critical}`",
        "",
    ]

    # ── Breakdown Error ──
    error_breakdown = summary.get("error_breakdown", {})
    if error_breakdown:
        lines.append("❌ *BREAKDOWN ERROR KONEKSI:*")
        for cat, count in error_breakdown.items():
            lines.append(f"  • {cat}: `{count}`")
        lines.append("")

    # ── Distribusi Tipe Anomali ──
    anomaly_dist = summary.get("anomaly_type_distribution", {})
    if anomaly_dist:
        lines.append("🧬 *TIPE ANOMALI DITEMUKAN:*")
        for atype, count in sorted(anomaly_dist.items(), key=lambda x: -x[1])[:8]:
            lines.append(f"  • {atype}: `{count} kasus`")
        lines.append("")

    # ── Top 5 URL dengan Anomali Terbanyak ──
    top5 = summary.get("top_5_anomalous_urls", [])
    if top5:
        lines.append("🏴‍☠️ *TOP 5 URL PALING MENCURIGAKAN:*")
        for i, item in enumerate(top5, 1):
            flag = "🚨" if item.get("has_critical") else "⚠️"
            url_short = item["url"][:60] + ("..." if len(item["url"]) > 60 else "")
            lines.append(f"\n*{i}. {flag} {url_short}*")
            lines.append(f"   Jumlah Anomali: `{item['anomaly_count']}`")
            for preview in item.get("anomaly_previews", [])[:2]:
                lines.append(f"   ▸ [{preview.get('severity')}] {preview.get('label', '')[:60]}")
                snippet = preview.get("snippet", "")
                if snippet:
                    lines.append(f"     `{snippet[:80]}`")

    lines.append("")
    lines.append("─────────────────────────")
    lines.append("🤖 _Generated by LinkScanner v1.0_")

    return "\n".join(lines)
