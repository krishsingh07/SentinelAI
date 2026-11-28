from collections.abc import Generator
from pathlib import Path
import os

from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.engine import URL
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


load_dotenv(Path(__file__).resolve().parents[3] / ".env", override=False)

_default_database = Path(__file__).resolve().parents[1] / "sentinel_fastapi.db"
DATABASE_URL = os.getenv("DATABASE_URL") or URL.create(
    "sqlite+pysqlite",
    database=str(_default_database),
).render_as_string(hide_password=False)

_connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=_connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def run_db_migrations(target_engine=None) -> None:
    eng = target_engine or engine
    try:
        with eng.connect() as connection:
            raw_conn = getattr(connection, "connection", None)
            if raw_conn is None:
                return
            cursor = raw_conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='targets'")
            if not cursor.fetchone():
                return

            cursor.execute("PRAGMA table_info(targets)")
            existing_cols = {row[1] for row in cursor.fetchall()}

            if "is_archived" not in existing_cols:
                cursor.execute("ALTER TABLE targets ADD COLUMN is_archived BOOLEAN NOT NULL DEFAULT 0")
            if "archived_at" not in existing_cols:
                cursor.execute("ALTER TABLE targets ADD COLUMN archived_at TIMESTAMP")
            if "previous_authorization_status" not in existing_cols:
                cursor.execute("ALTER TABLE targets ADD COLUMN previous_authorization_status VARCHAR(32)")
            raw_conn.commit()
    except Exception:
        # Log or pass safely for non-sqlite dialects or during test initializations
        pass


def get_db() -> Generator[Session, None, None]:
    with SessionLocal() as session:
        yield session
