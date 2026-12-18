from app.db import _engine_connect_args


def test_sqlite_engine_options_include_check_same_thread() -> None:
    assert _engine_connect_args("sqlite:///./agenttrust.db") == {"check_same_thread": False}


def test_non_sqlite_engine_options_are_empty() -> None:
    assert _engine_connect_args("postgresql+psycopg://user:pass@localhost/dbname") == {}
