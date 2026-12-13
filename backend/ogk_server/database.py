from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


def _ensure_sqlite_dir(db_url: str) -> None:
    if not db_url.startswith("sqlite:///"):
        return
    raw_path = db_url.removeprefix("sqlite:///")
    if raw_path == ":memory:":
        return
    Path(raw_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)


def create_wal_engine(db_url: str) -> Engine:
    _ensure_sqlite_dir(db_url)
    connect_args: dict[str, Any] = {}
    if db_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30.0

    engine = create_engine(
        db_url,
        connect_args=connect_args,
        future=True,
        pool_pre_ping=True,
    )

    if db_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.close()

    return engine


class DatabaseManager:
    def __init__(self, db_url: str) -> None:
        self.db_url = db_url
        self.engine = create_wal_engine(db_url)
        self.SessionLocal = sessionmaker(
            bind=self.engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )

    def create_tables(self) -> None:
        import ogk_server.models  # noqa: F401

        Base.metadata.create_all(bind=self.engine)
        self._migrate_sqlite_parent_columns()

    def _migrate_sqlite_parent_columns(self) -> None:
        if not self.db_url.startswith("sqlite"):
            return
        table_migrations: dict[str, dict[str, str]] = {
            "parent_users": {
                "failed_login_attempts": "INTEGER NOT NULL DEFAULT 0",
                "locked_until": "DATETIME",
                "totp_secret": "VARCHAR(64)",
                "totp_pending_secret": "VARCHAR(64)",
                "totp_enabled": "BOOLEAN NOT NULL DEFAULT 0",
            },
            "device_app_rules": {
                "sha256_hashes_json": "TEXT NOT NULL DEFAULT '[]'",
                "block_reason": "TEXT",
                "block_duration_label": "VARCHAR(120)",
                "block_until": "DATETIME",
            },
            "device_web_categories": {
                "reason": "TEXT",
            },
            "devices": {
                "consent_pending": "BOOLEAN NOT NULL DEFAULT 0",
                "consent_change_summary": "TEXT",
                "consent_acknowledged_at": "VARCHAR(64)",
                "weekday_limit_minutes": "INTEGER",
                "weekend_limit_minutes": "INTEGER",
                "custom_age_profiles_json": "TEXT",
                "usage_reset_seq": "INTEGER NOT NULL DEFAULT 0",
                "usage_date": "VARCHAR(10) NOT NULL DEFAULT ''",
                "usage_reset_at": "VARCHAR(40) NOT NULL DEFAULT ''",
                "quota_locked": "BOOLEAN NOT NULL DEFAULT 0",
                "schedule_matrix_json": "TEXT",
                "schedule_locked": "BOOLEAN NOT NULL DEFAULT 0",
                "grace_period_seconds": "INTEGER NOT NULL DEFAULT 60",
                "grace_remaining_seconds": "INTEGER NOT NULL DEFAULT 0",
                "active_warning_level": "INTEGER",
                "idle_seconds": "INTEGER NOT NULL DEFAULT 0",
                "is_idle_paused": "BOOLEAN NOT NULL DEFAULT 0",
                "clock_tamper_count": "INTEGER NOT NULL DEFAULT 0",
                "last_clock_tamper_message": "TEXT",
                "category_budgets_json": "TEXT",
                "category_usage_seconds_json": "TEXT",
                "active_category": "VARCHAR(40)",
            },
        }
        with self.engine.begin() as conn:
            for table_name, required_columns in table_migrations.items():
                existing = {
                    row[1]
                    for row in conn.execute(
                        text(f"PRAGMA table_info({table_name})")
                    ).fetchall()
                }
                for col_name, col_def in required_columns.items():
                    if col_name not in existing:
                        conn.execute(
                            text(
                                f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}"
                            )
                        )

    def get_session(self) -> Generator[Session, None, None]:
        db = self.SessionLocal()
        try:
            yield db
        finally:
            db.close()
