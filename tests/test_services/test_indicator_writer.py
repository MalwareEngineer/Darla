"""``KitIndicatorWriter``: idempotent indicator writes for one kit.

Pipeline steps can re-run on a kit (Reanalyze, stalled-kit recovery,
Celery redelivery), so writing an indicator the kit already holds must
be a no-op.  "Already holds" means the same type, value, context and
source file: the same value seen in two places is two observations and
both are kept.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from darla.models import Base
from darla.models.indicator import Indicator, IndicatorType
from darla.models.kit import Kit, KitStatus
from darla.services.indicator_writer import KitIndicatorWriter


@pytest.fixture()
def db() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine, tables=[Kit.__table__, Indicator.__table__])
    session = Session(engine)
    try:
        yield session
    finally:
        session.close()


def _make_kit(db: Session) -> uuid.UUID:
    kit = Kit(
        id=uuid.uuid4(),
        source_url="https://example.test/lure",
        status=KitStatus.ANALYZING,
        chain_depth=0,
    )
    db.add(kit)
    db.flush()
    return kit.id


def _count(db: Session, kit_id: uuid.UUID) -> int:
    return db.execute(
        select(func.count(Indicator.id)).where(Indicator.kit_id == kit_id)
    ).scalar_one()


EMAIL = dict(
    type=IndicatorType.EMAIL,
    value="drop@acme.test",
    context='$to = "drop@acme.test";',
    source_file="send.php",
    confidence=90,
)


def test_same_indicator_twice_in_one_run_is_written_once(db):
    kit_id = _make_kit(db)
    writer = KitIndicatorWriter(db, kit_id)

    assert writer.add(**EMAIL) is True
    assert writer.add(**EMAIL) is False
    db.flush()

    assert _count(db, kit_id) == 1


def test_indicator_from_an_earlier_run_is_not_written_again(db):
    kit_id = _make_kit(db)
    KitIndicatorWriter(db, kit_id).add(**EMAIL)
    db.commit()

    # A later run builds its own writer, which must see the stored row.
    assert KitIndicatorWriter(db, kit_id).add(**EMAIL) is False
    db.commit()

    assert _count(db, kit_id) == 1


def test_same_value_in_another_place_is_a_separate_indicator(db):
    kit_id = _make_kit(db)
    writer = KitIndicatorWriter(db, kit_id)

    writer.add(**EMAIL)
    assert writer.add(**{**EMAIL, "source_file": "config.php"}) is True
    assert writer.add(**{**EMAIL, "context": "oauth_login_hint"}) is True
    db.flush()

    assert _count(db, kit_id) == 3


def test_missing_context_and_source_file_still_deduplicate(db):
    kit_id = _make_kit(db)
    domain = dict(type=IndicatorType.DOMAIN, value="evil.test", confidence=95)

    KitIndicatorWriter(db, kit_id).add(**domain)
    db.commit()
    assert KitIndicatorWriter(db, kit_id).add(**domain) is False


def test_other_kits_do_not_suppress_this_kits_indicator(db):
    kit_a = _make_kit(db)
    kit_b = _make_kit(db)
    KitIndicatorWriter(db, kit_a).add(**EMAIL)
    db.commit()

    assert KitIndicatorWriter(db, kit_b).add(**EMAIL) is True
    db.commit()

    assert _count(db, kit_a) == 1
    assert _count(db, kit_b) == 1


def test_analyst_linked_indicator_is_kept_and_not_duplicated(db):
    kit_id = _make_kit(db)
    actor_id = uuid.uuid4()
    db.add(Indicator(kit_id=kit_id, actor_id=actor_id, **EMAIL))
    db.commit()

    assert KitIndicatorWriter(db, kit_id).add(**EMAIL) is False
    db.commit()

    rows = db.execute(select(Indicator).where(Indicator.kit_id == kit_id)).scalars().all()
    assert len(rows) == 1
    assert rows[0].actor_id == actor_id


def test_plain_string_type_matches_stored_enum(db):
    kit_id = _make_kit(db)
    KitIndicatorWriter(db, kit_id).add(**EMAIL)
    db.commit()

    assert KitIndicatorWriter(db, kit_id).add(**{**EMAIL, "type": "email"}) is False
