from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import settings


class Base(DeclarativeBase):
    pass


engine = create_engine(settings.database_url, connect_args={"check_same_thread": False})


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_conn, _record):
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA foreign_keys=ON")  # SQLite ignores FKs unless enabled per connection
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA synchronous=NORMAL")
    cur.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


_SQLITE_MIGRATIONS = [
    ("emails", "sender_wrapped_key", "TEXT"),
    ("emails", "sender_ephemeral_public_key", "TEXT"),
    ("emails", "sender_wrap_nonce", "VARCHAR(64)"),
    ("recipients", "burn_consumed_at", "DATETIME"),
    ("attachments", "nonce", "VARCHAR(64)"),
]


def _migrate_sqlite_columns() -> None:
    with engine.begin() as conn:
        for table, col, col_type in _SQLITE_MIGRATIONS:
            existing = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()}
            if col not in existing:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {col_type}"))


def init_db() -> None:
    import app.models  # noqa: F401  (registers all tables on Base.metadata)

    Base.metadata.create_all(bind=engine)
    _migrate_sqlite_columns()
