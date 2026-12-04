from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession
from ..config import settings
from ..database import get_db
from ..schemas import TelegramTestRequest, SettingUpdateRequest
from ..services.telegram import send_telegram_message

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])

@router.get("/")
async def get_settings(request: Request):
    base_url = str(request.base_url).rstrip("/")
    install_command = (
        f"curl -sSL {base_url}/install-agent.sh | sudo bash -s -- "
        f"--server {base_url} --token {settings.ENROLLMENT_TOKEN}"
    )
    return {
        "app_name": settings.APP_NAME,
        "enrollment_token": settings.ENROLLMENT_TOKEN,
        "telegram_enabled": bool(settings.TELEGRAM_BOT_TOKEN and settings.TELEGRAM_CHAT_ID),
        "telegram_chat_id": settings.TELEGRAM_CHAT_ID if settings.TELEGRAM_CHAT_ID else "",
        "telegram_bot_token_configured": bool(settings.TELEGRAM_BOT_TOKEN),
        "install_command": install_command
    }

@router.post("/telegram/test")
async def test_telegram(req: TelegramTestRequest):
    token = req.bot_token or settings.TELEGRAM_BOT_TOKEN
    cid = req.chat_id or settings.TELEGRAM_CHAT_ID

    if not token or not cid:
        return {"status": "error", "message": "Bot Token atau Chat ID belum diisi."}

    success = await send_telegram_message(req.message, bot_token=token, chat_id=cid)
    if success:
        return {"status": "ok", "message": "Pesan tes berhasil terkirim ke Telegram!"}
    else:
        return {"status": "error", "message": "Gagal mengirim ke Telegram. Pastikan Bot Token dan Chat ID valid."}

@router.post("/telegram/save")
async def save_telegram(req: TelegramTestRequest):
    if req.bot_token:
        settings.TELEGRAM_BOT_TOKEN = req.bot_token
    if req.chat_id:
        settings.TELEGRAM_CHAT_ID = req.chat_id
    return {"status": "ok", "message": "Konfigurasi Telegram berhasil disimpan ke memori server."}
