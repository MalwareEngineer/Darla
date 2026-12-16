"""Logging setup: SQL echo is its own switch, and setup is idempotent."""

from __future__ import annotations

import logging

import pytest

from darla.config import Settings
from darla.utils import logging as darla_logging


@pytest.fixture
def clean_root():
    """Snapshot and restore root/sqlalchemy logger state around a test."""
    root = logging.getLogger()
    sa = logging.getLogger("sqlalchemy.engine")
    saved = (list(root.handlers), root.level, sa.level)
    root.handlers = [h for h in root.handlers if not getattr(h, "_darla", False)]
    yield root
    root.handlers = saved[0]
    root.setLevel(saved[1])
    sa.setLevel(saved[2])


def test_sql_echo_is_independent_of_debug():
    # No-auth mode *requires* debug (RFC §16 guardrail), so tying SQL echo
    # to debug flooded every community deployment's logs with SQL.
    s = Settings(_env_file=None, debug=True)
    assert s.sql_echo is False


def test_engines_do_not_echo_by_default():
    from darla import database

    assert database.sync_engine.echo is False
    assert database.async_engine.echo is False


def test_setup_logging_is_idempotent(clean_root, monkeypatch):
    monkeypatch.setattr(
        darla_logging, "get_settings", lambda: Settings(_env_file=None, log_level="INFO")
    )
    darla_logging.setup_logging()
    darla_logging.setup_logging()

    ours = [h for h in clean_root.handlers if getattr(h, "_darla", False)]
    assert len(ours) == 1
    assert clean_root.level == logging.INFO


def test_setup_logging_quiets_sqlalchemy_unless_echo(clean_root, monkeypatch):
    monkeypatch.setattr(
        darla_logging, "get_settings", lambda: Settings(_env_file=None, debug=True)
    )
    darla_logging.setup_logging()
    assert logging.getLogger("sqlalchemy.engine").level == logging.WARNING
