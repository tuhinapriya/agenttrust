from collections.abc import Generator
from functools import lru_cache
from importlib.util import find_spec

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from app.config import get_settings

Base = declarative_base()


def _engine_connect_args(database_url: str) -> dict[str, bool]:
    if database_url.startswith("sqlite"):
        return {"check_same_thread": False}
    return {}


def _ensure_postgres_driver_available(database_url: str) -> None:
    database_url_lower = database_url.lower()
    if not database_url_lower.startswith("postgresql"):
        return
    if not database_url_lower.startswith("postgresql+psycopg://"):
        raise RuntimeError(
            "PostgreSQL DATABASE_URL must start with postgresql+psycopg://. "
            "Update configuration and install optional dependency with "
            "`python -m pip install -e '.[postgres]'`."
        )
    if find_spec("psycopg") is None:
        raise RuntimeError(
            "PostgreSQL requires psycopg. Install optional dependency with "
            "`python -m pip install -e '.[postgres]'` "
            "and use a SQLAlchemy URL like postgresql+psycopg://user:pass@host/dbname."
        )


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    settings = get_settings()
    _ensure_postgres_driver_available(settings.database_url)
    return create_engine(settings.database_url, connect_args=_engine_connect_args(settings.database_url))


def _session_factory() -> sessionmaker[Session]:
    return sessionmaker(autocommit=False, autoflush=False, bind=get_engine())


def create_db_and_tables() -> None:
    Base.metadata.create_all(bind=get_engine())


def get_db() -> Generator[Session, None, None]:
    db = _session_factory()()
    try:
        yield db
    finally:
        db.close()
