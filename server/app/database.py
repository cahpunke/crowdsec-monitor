import logging
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import declarative_base
from sqlalchemy import event
from sqlalchemy.pool import NullPool
from .config import settings

logger = logging.getLogger(__name__)

engine = create_async_engine(
    settings.DATABASE_URL,
    echo=False,
    connect_args={"check_same_thread": False},
    poolclass=NullPool
)

# Enable WAL mode for SQLite for better concurrency and fast async queries
@event.listens_for(engine.sync_engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)

Base = declarative_base()

async def get_db():
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()

async def init_db():
    async with engine.begin() as conn:
        from . import models
        await conn.run_sync(Base.metadata.create_all)

        # Safe Column Migrations for existing SQLite database
        def migrate_columns(sync_conn):
            cursor = sync_conn.connection.cursor()
            cursor.execute("PRAGMA table_info(hosts)")
            existing_cols = [row[1] for row in cursor.fetchall()]
            new_cols = [
                ("maldet_installed", "BOOLEAN DEFAULT 0"),
                ("maldet_version", "VARCHAR(50) DEFAULT ''"),
                ("clamav_installed", "BOOLEAN DEFAULT 0"),
                ("clamav_version", "VARCHAR(50) DEFAULT ''"),
                ("maldet_monitor_active", "BOOLEAN DEFAULT 0"),
                ("maldet_last_scan", "DATETIME NULL"),
                ("maldet_quarantine_count", "INTEGER DEFAULT 0"),
                ("maldet_recent_hits", "TEXT NULL"),
                ("maldet_web_paths", "TEXT NULL")
            ]
            for col_name, col_type in new_cols:
                if col_name not in existing_cols:
                    try:
                        cursor.execute(f"ALTER TABLE hosts ADD COLUMN {col_name} {col_type}")
                        logger.info(f"Migrated column {col_name} to table hosts.")
                    except Exception as e:
                        logger.warning(f"Column migration {col_name} warning: {e}")
            cursor.close()

        await conn.run_sync(migrate_columns)
    logger.info("Database initialized successfully.")
