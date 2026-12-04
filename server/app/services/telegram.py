import time
import logging
import httpx
from typing import Optional, Dict
from ..config import settings

logger = logging.getLogger(__name__)

# In-memory deduplication cache: {fingerprint: last_sent_timestamp}
_dedupe_cache: Dict[str, float] = {}
DEDUPE_WINDOW_SECONDS = 300  # 5 minutes suppression for identical events

async def send_telegram_message(text: str, bot_token: Optional[str] = None, chat_id: Optional[str] = None) -> bool:
    token = bot_token or settings.TELEGRAM_BOT_TOKEN
    cid = chat_id or settings.TELEGRAM_CHAT_ID

    if not token or not cid:
        logger.debug("Telegram credentials not configured; skipping notification.")
        return False

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {
        "chat_id": cid,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True
    }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code == 200:
                logger.info("Telegram notification sent successfully.")
                return True
            else:
                logger.error(f"Failed to send Telegram message: {resp.status_code} - {resp.text}")
                return False
    except Exception as e:
        logger.error(f"Error connecting to Telegram API: {e}")
        return False

async def notify_new_ban(hostname: str, ip: str, scenario: str, duration: str = "4h"):
    # Deduplication fingerprint
    fp = f"ban:{hostname}:{ip}:{scenario}"
    now = time.time()
    last_sent = _dedupe_cache.get(fp, 0)
    if now - last_sent < DEDUPE_WINDOW_SECONDS:
        logger.debug(f"Suppressing duplicate ban alert for {ip} on {hostname}")
        return

    _dedupe_cache[fp] = now

    msg = (
        f"🚨 <b>[CROWDSEC NOC] NEW IP BANNED</b>\n\n"
        f"🖥 <b>Host:</b> <code>{hostname}</code>\n"
        f"🚫 <b>Attacker IP:</b> <code>{ip}</code>\n"
        f"🎯 <b>Scenario:</b> <code>{scenario}</code>\n"
        f"⏱ <b>Duration:</b> {duration}\n"
        f"🕒 <b>Time:</b> {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
    )
    await send_telegram_message(msg)

async def notify_host_down(hostname: str, ip: str, last_seen_seconds: int):
    fp = f"host_down:{hostname}"
    now = time.time()
    last_sent = _dedupe_cache.get(fp, 0)
    if now - last_sent < DEDUPE_WINDOW_SECONDS:
        return

    _dedupe_cache[fp] = now

    msg = (
        f"⚠️ <b>[CROWDSEC NOC] HOST UNREACHABLE</b>\n\n"
        f"🖥 <b>Host:</b> <code>{hostname}</code> ({ip})\n"
        f"❌ <b>Status:</b> OFFLINE\n"
        f"⏳ <b>No Heartbeat for:</b> {last_seen_seconds}s\n"
        f"⚠️ <i>Periksa service crowdsec-agent di host tersebut.</i>"
    )
    await send_telegram_message(msg)

async def notify_host_recovered(hostname: str, ip: str):
    msg = (
        f"✅ <b>[CROWDSEC NOC] HOST RECOVERED</b>\n\n"
        f"🖥 <b>Host:</b> <code>{hostname}</code> ({ip})\n"
        f"🟢 <b>Status:</b> ONLINE & Synced\n"
    )
    await send_telegram_message(msg)
