
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import settings


class Base(DeclarativeBase):
    pass


def create_database_engine():
    database_url = settings.database_url

    if database_url.startswith("sqlite"):
        engine = create_engine(
            database_url,
            connect_args={"check_same_thread": False}
        )

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.close()

        return engine

    if database_url.startswith("mysql"):
        connect_args = {}

        if settings.db_ssl_ca:
            connect_args["ssl"] = {
                "ca": settings.db_ssl_ca
            }

        return create_engine(
            database_url,
            connect_args=connect_args,
            pool_pre_ping=True,
            pool_recycle=300,
        )

    raise ValueError(
        "Unsupported database URL. Use SQLite or MySQL."
    )


engine = create_database_engine()

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False
)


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


def _migrate_sqlite_columns():
    with engine.begin() as conn:
        for table, col, col_type in _SQLITE_MIGRATIONS:
            existing = {
                row[1]
                for row in conn.execute(
                    text(f"PRAGMA table_info({table})")
                ).fetchall()
            }

            if col not in existing:
                conn.execute(
                    text(
                        f"ALTER TABLE {table} "
                        f"ADD COLUMN {col} {col_type}"
                    )
                )


def init_db():
    import app.models  # noqa: F401

    Base.metadata.create_all(bind=engine)

    if settings.database_url.startswith("sqlite"):
        _migrate_sqlite_columns()
