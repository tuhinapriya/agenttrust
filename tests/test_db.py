import pytest

from app.db import _engine_connect_args, _ensure_postgres_driver_available


def test_sqlite_engine_options_include_check_same_thread() -> None:
    assert _engine_connect_args("sqlite:///./agenttrust.db") == {"check_same_thread": False}


def test_non_sqlite_engine_options_are_empty() -> None:
    assert _engine_connect_args("postgresql+psycopg://user:pass@localhost/dbname") == {}


def test_postgres_dependency_error_is_actionable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.db.find_spec", lambda _: None)

    with pytest.raises(RuntimeError, match=r"\.\[postgres\]"):
        _ensure_postgres_driver_available("postgresql+psycopg://user:pass@localhost/dbname")


def test_sqlite_does_not_require_postgres_driver(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.db.find_spec", lambda _: None)
    _ensure_postgres_driver_available("sqlite:///./agenttrust.db")


def test_postgres_non_psycopg_dialect_is_rejected() -> None:
    with pytest.raises(RuntimeError, match=r"postgresql\+psycopg://"):
        _ensure_postgres_driver_available("postgresql+psycopg2://user:pass@localhost/dbname")
