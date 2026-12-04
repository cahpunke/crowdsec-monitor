import os
from pathlib import Path
from pydantic_settings import BaseSettings

BASE_DIR = Path(__file__).resolve().parent.parent

class Settings(BaseSettings):
    APP_NAME: str = "CrowdSec Central NOC"
    DEBUG: bool = True
    HOST: str = "0.0.0.0"
    PORT: int = 8888
    
    # Database
    DATA_DIR: Path = BASE_DIR / "data"
    DATABASE_URL: str = f"sqlite+aiosqlite:///{DATA_DIR}/crowdsec_monitor.db"
    
    # Security & Credentials
    CONFIG_DIR: Path = BASE_DIR / "config"
    HOST_CREDENTIALS_FILE: Path = BASE_DIR / "config" / "host_ssh_credentials.json"
    SECRET_KEY: str = os.getenv("SECRET_KEY", "rektorat-crowdsec-supersecret-token-key-2026")
    ENROLLMENT_TOKEN: str = os.getenv("ENROLLMENT_TOKEN", "crowdsec-noc-enroll-key-2026")
    
    # Polling & Health thresholds
    HEARTBEAT_TIMEOUT_SECONDS: int = 180  # Mark host offline if no heartbeat > 180s (3 minutes)
    DEGRADED_THRESHOLD_SECONDS: int = 120 # Mark host degraded if no heartbeat > 120s (2 minutes)
    
    # Telegram
    TELEGRAM_BOT_TOKEN: str = os.getenv("TELEGRAM_BOT_TOKEN", "")
    TELEGRAM_CHAT_ID: str = os.getenv("TELEGRAM_CHAT_ID", "")
    TELEGRAM_ENABLED: bool = False
    
    # Gemini AI
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-flash-latest")
    
    class Config:
        env_file = ".env"
        extra = "ignore"

settings = Settings()
settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
settings.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
