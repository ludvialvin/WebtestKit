"""Fixture pytest bersama untuk semua modul tes."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import bootstrap_db, create_app  # noqa: E402


@pytest.fixture()
def app(tmp_path):
    db_path = tmp_path / "test.sqlite3"
    app = create_app({"DATABASE": str(db_path), "SECRET_KEY": "test", "TESTING": True})
    info = bootstrap_db(app)
    assert info["created"] and info["username"] == "admin"
    yield app


@pytest.fixture()
def client(app):
    return app.test_client()
