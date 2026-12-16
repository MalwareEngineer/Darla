"""Structured logging configuration for Darla."""

import logging
import sys

from darla.config import get_settings


def setup_logging() -> None:
    """Configure root logging for the API process from ``PK_LOG_LEVEL``.

    Without a root handler, ``darla.*`` INFO records from API routes
    (e.g. the YARA playground's save/delete trail) were silently dropped:
    uvicorn only configures its own loggers.  Celery workers configure
    logging themselves and don't call this.

    Idempotent: building the app twice (tests, ``--reload``) must not
    double every log line.
    """
    settings = get_settings()
    level = getattr(logging, settings.log_level.upper(), logging.INFO)

    root = logging.getLogger()
    root.setLevel(level)

    if not any(getattr(h, "_darla", False) for h in root.handlers):
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
        handler._darla = True  # type: ignore[attr-defined]
        root.addHandler(handler)

    # Quiet noisy libraries
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    if not settings.sql_echo:
        # ``echo=True`` on the engine manages its own logger; otherwise
        # keep SQL out of the stream even at PK_LOG_LEVEL=DEBUG.
        logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
