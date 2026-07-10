"""
telegram_sender.py - Modul untuk mengirim laporan ke Telegram Bot.
"""

import asyncio
import json
import os
import aiohttp
from colorama import Fore, Style


TELEGRAM_API_BASE = "https://api.telegram.org/bot{token}"


async def send_telegram_message(
    bot_token: str,
    chat_id: str,
    text: str,
    parse_mode: str = "Markdown",
    max_retries: int = 3,
) -> bool:
    """
    Mengirim pesan teks ke Telegram Bot.
    Otomatis memotong pesan jika terlalu panjang (>4096 karakter).

    Args:
        bot_token: Token bot Telegram.
        chat_id: ID chat tujuan.
        text: Teks pesan yang akan dikirim.
        parse_mode: Format pesan ("Markdown" atau "HTML").
        max_retries: Jumlah percobaan ulang jika gagal.

    Returns:
        True jika berhasil dikirim, False jika gagal.
    """
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    MAX_LENGTH = 4096  # Batas karakter Telegram per pesan

    # Potong pesan jika terlalu panjang dan kirim dalam beberapa bagian
    chunks = []
    while len(text) > MAX_LENGTH:
        # Cari titik potong yang aman (akhir baris)
        split_at = text.rfind("\n", 0, MAX_LENGTH)
        if split_at == -1:
            split_at = MAX_LENGTH
        chunks.append(text[:split_at])
        text = text[split_at:].lstrip("\n")
    chunks.append(text)  # Sisa teks terakhir

    success_all = True
    async with aiohttp.ClientSession() as session:
        for chunk_idx, chunk in enumerate(chunks):
            payload = {
                "chat_id": chat_id,
                "text": chunk,
                "parse_mode": parse_mode,
                "disable_web_page_preview": True,
            }

            for attempt in range(max_retries):
                try:
                    async with session.post(
                        url,
                        json=payload,
                        timeout=aiohttp.ClientTimeout(total=30)
                    ) as resp:
                        resp_json = await resp.json()

                        if resp_json.get("ok"):
                            if len(chunks) > 1:
                                print(f"{Fore.GREEN}[TELEGRAM] Bagian {chunk_idx+1}/{len(chunks)} terkirim.{Style.RESET_ALL}")
                            else:
                                print(f"{Fore.GREEN}[TELEGRAM] ✅ Laporan berhasil dikirim ke Telegram!{Style.RESET_ALL}")
                            break  # Berhasil, lanjut ke chunk berikutnya
                        else:
                            error_desc = resp_json.get("description", "Unknown error")
                            print(f"{Fore.YELLOW}[TELEGRAM] Percobaan {attempt+1}: Gagal - {error_desc}{Style.RESET_ALL}")

                            # Jika error karena Markdown, coba kirim sebagai plain text
                            if "can't parse" in error_desc.lower() and parse_mode != "":
                                payload["parse_mode"] = ""
                                print(f"{Fore.YELLOW}[TELEGRAM] Mencoba ulang tanpa formatting...{Style.RESET_ALL}")

                except asyncio.TimeoutError:
                    print(f"{Fore.YELLOW}[TELEGRAM] Timeout percobaan {attempt+1}/{max_retries}{Style.RESET_ALL}")
                    await asyncio.sleep(5)

                except Exception as e:
                    print(f"{Fore.RED}[TELEGRAM] Error: {e}{Style.RESET_ALL}")
                    await asyncio.sleep(5)
            else:
                # Loop retry habis tanpa berhasil
                success_all = False
                print(f"{Fore.RED}[TELEGRAM] ❌ Gagal mengirim bagian {chunk_idx+1} setelah {max_retries} percobaan.{Style.RESET_ALL}")

    return success_all


async def send_telegram_file(
    bot_token: str,
    chat_id: str,
    filepath: str,
    caption: str = "",
) -> bool:
    """
    Mengirim file (JSON/CSV) sebagai dokumen ke Telegram.

    Args:
        bot_token: Token bot Telegram.
        chat_id: ID chat tujuan.
        filepath: Path file yang akan dikirim.
        caption: Caption untuk file.

    Returns:
        True jika berhasil, False jika gagal.
    """
    if not os.path.exists(filepath):
        print(f"{Fore.RED}[TELEGRAM] File tidak ditemukan: {filepath}{Style.RESET_ALL}")
        return False

    url = f"https://api.telegram.org/bot{bot_token}/sendDocument"

    async with aiohttp.ClientSession() as session:
        try:
            with open(filepath, "rb") as f:
                form = aiohttp.FormData()
                form.add_field("chat_id", chat_id)
                form.add_field("caption", caption[:1024] if caption else "")
                form.add_field(
                    "document",
                    f,
                    filename=os.path.basename(filepath),
                    content_type="application/octet-stream"
                )

                async with session.post(
                    url,
                    data=form,
                    timeout=aiohttp.ClientTimeout(total=60)
                ) as resp:
                    resp_json = await resp.json()
                    if resp_json.get("ok"):
                        print(f"{Fore.GREEN}[TELEGRAM] ✅ File '{os.path.basename(filepath)}' berhasil dikirim!{Style.RESET_ALL}")
                        return True
                    else:
                        print(f"{Fore.RED}[TELEGRAM] Gagal kirim file: {resp_json.get('description')}{Style.RESET_ALL}")
                        return False

        except Exception as e:
            print(f"{Fore.RED}[TELEGRAM] Error kirim file: {e}{Style.RESET_ALL}")
            return False


async def validate_telegram_config(bot_token: str, chat_id: str) -> bool:
    """
    Memvalidasi konfigurasi Telegram bot sebelum mengirim laporan.
    Menggunakan endpoint getMe untuk mengecek token bot.

    Args:
        bot_token: Token bot Telegram.
        chat_id: ID chat tujuan.

    Returns:
        True jika konfigurasi valid, False jika tidak.
    """
    url = f"https://api.telegram.org/bot{bot_token}/getMe"

    async with aiohttp.ClientSession() as session:
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                data = await resp.json()
                if data.get("ok"):
                    bot_name = data["result"].get("username", "Unknown")
                    print(f"{Fore.GREEN}[TELEGRAM] ✅ Bot valid: @{bot_name}{Style.RESET_ALL}")
                    return True
                else:
                    print(f"{Fore.RED}[TELEGRAM] ❌ Token bot tidak valid: {data.get('description')}{Style.RESET_ALL}")
                    return False
        except Exception as e:
            print(f"{Fore.RED}[TELEGRAM] ❌ Tidak bisa terkoneksi ke Telegram: {e}{Style.RESET_ALL}")
            return False
