import os

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import sessionmaker, declarative_base

DB_PATH = os.getenv(
    "DEFYNEX_DB_PATH", os.path.join(os.path.dirname(__file__), "..", "Defynex.db")
)
SQLALCHEMY_DATABASE_URL = f"sqlite:///{DB_PATH}"

engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False}
)


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_conn, _record):
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA foreign_keys=ON")
    cur.execute("PRAGMA secure_delete=ON")
    cur.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Columns added after the first release. create_all() does not alter
# existing tables, so add them in place for databases created earlier.
_ADDED_COLUMNS = {
    "alerts": {
        "ai_summary": "TEXT",
        "updated_at": "DATETIME",
        "owner": "VARCHAR(120)",
    },
    "chat_messages": {
        "owner": "VARCHAR(120)",
    },
}


def migrate() -> None:
    insp = inspect(engine)
    with engine.begin() as conn:
        for table, cols in _ADDED_COLUMNS.items():
            if not insp.has_table(table):
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols.items():
                if name not in existing:
                    # Names come from the constant above, never from input.
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
