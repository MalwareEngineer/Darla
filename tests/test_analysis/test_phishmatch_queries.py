"""DB-backed tests for :class:`PhishMatchScorer`: output pin + query count.

``test_phishmatch_scoring.py`` covers the signal math on in-memory stubs.
This module runs the scorer end to end against a real (SQLite) session to
pin two things the per-signal tests can't see:

1. **Output.**  ``score_kit`` / ``suggest_kits_for_entity`` return exactly
   what the original row-at-a-time implementation returned on a fixture
   that exercises every signal, the surface floor, unattributed overlap,
   non-analyzed kits and the candidate-prefilter's near misses (substring
   YARA rule and redirect host, case-only IOC differences).  The expected
   payloads were captured from that implementation before the bulk-load
   refactor.
2. **Query count.**  The number of SQL statements per request does not
   grow with the number of kits, indicators or entities.

TLSH distances come from a lookup table (``compute_tlsh_distance`` is
monkeypatched, as in the pure-logic tests) so the fixture can place kits
at exact distances without depending on real TLSH digests.

All data is synthetic (``.test`` domains, fake tokens).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from sqlalchemy import JSON, MetaData, create_engine, event
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from darla.analysis import phishmatch
from darla.analysis.phishmatch import PhishMatchScorer
from darla.models import (
    Actor,
    AnalysisResult,
    Base,
    Campaign,
    Family,
    Indicator,
    Kit,
    KitStatus,
)
from darla.models.analysis_result import AnalysisType
from darla.models.associations import campaign_kits, family_kits, kit_actors
from darla.models.indicator import IndicatorType

# ---------------------------------------------------------------------------
# Engine / session
# ---------------------------------------------------------------------------


def _make_engine() -> Engine:
    """In-memory SQLite with every table the scorer reads.

    Actor / Family / Campaign carry Postgres ``ARRAY`` columns SQLite can't
    render, so those three are created from a private metadata copy with
    the ARRAY columns downgraded to JSON (the scorer never reads them).
    """
    # insertmanyvalues trips over the Postgres UUID type on SQLite when
    # several kits are flushed at once; plain executemany is fine here.
    engine = create_engine("sqlite:///:memory:", use_insertmanyvalues=False)

    # The attribution junctions default ``attributed_at`` to Postgres's
    # ``now()``; give SQLite one.
    @event.listens_for(engine, "connect")
    def _sqlite_now(dbapi_conn, _record) -> None:
        dbapi_conn.create_function("now", 0, lambda: "2026-01-01 00:00:00")

    Base.metadata.create_all(engine, tables=[
        Kit.__table__,
        Indicator.__table__,
        AnalysisResult.__table__,
        kit_actors,
        family_kits,
        campaign_kits,
    ])
    entity_md = MetaData()
    for table in (Actor.__table__, Family.__table__, Campaign.__table__):
        copy = table.to_metadata(entity_md)
        for column in copy.columns:
            if isinstance(column.type, ARRAY):
                column.type = JSON()
    entity_md.create_all(engine)
    return engine


@contextmanager
def _count_queries(engine: Engine) -> Iterator[list[str]]:
    statements: list[str] = []

    def _on_execute(_conn, _cursor, statement, *_args) -> None:
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", _on_execute)
    try:
        yield statements
    finally:
        event.remove(engine, "before_cursor_execute", _on_execute)


def _uid(n: int) -> uuid.UUID:
    # Leading hex letter: SQLite gives the ``UUID`` column NUMERIC affinity
    # and would turn an all-digit hex string into an integer.
    return uuid.UUID(int=(0xA << 124) | n)


# ---------------------------------------------------------------------------
# Fixture corpus for the output pin
# ---------------------------------------------------------------------------

# Kit ids ascend in insertion order, so every "natural" row order SQLite
# could pick (rowid, primary key, kit_id) agrees.
S, K1, K2, K3, K4, K5, K6, K7, K8, K9, K10, K11, K12 = (
    _uid(0x100 + i) for i in range(13)
)
A1, A2, A3, A4 = (_uid(0x200 + i) for i in range(4))
F1, F2 = (_uid(0x300 + i) for i in range(2))
C1, C2, C3 = (_uid(0x400 + i) for i in range(3))
MISSING = _uid(0xDEAD)

# Symmetric TLSH distance table; unlisted pairs are far apart.
_TLSH_DISTANCES = {
    frozenset({"T_S", "T_K1"}): 10,    # near-duplicate → full 40
    frozenset({"T_S", "T_K2"}): 90,    # linear decay → 20
    frozenset({"T_S", "T_K6"}): 200,   # beyond TLSH_MAX_DISTANCE → 0
    frozenset({"T_K1", "T_K2"}): 40,   # 40 * (1 - 10/120)
    frozenset({"T_S", "T_K12"}): 150,  # exactly the max → 0, no evidence
}


def _fake_tlsh_distance(a: str, b: str) -> int | None:
    if a == b:
        return 0
    if "BAD" in (a, b):
        return None  # invalid digest → compute_tlsh_distance returns None
    return _TLSH_DISTANCES.get(frozenset({a, b}), 300)


@pytest.fixture()
def fake_tlsh(monkeypatch):
    monkeypatch.setattr(phishmatch, "compute_tlsh_distance", _fake_tlsh_distance)


def _yara(*rules: str) -> dict:
    return {
        "rules_loaded": 12,
        "matches": [
            {"rule": r, "namespace": "default", "tags": [], "meta": {},
             "strings": ["$s1"], "source_file": None}
            for r in rules
        ],
        "match_count": len(rules),
    }


def _redirect(*urls: str, final_url: str = "") -> dict:
    return {
        "hops": [
            {"url": u, "location": None, "status_code": 302} for u in urls
        ],
        "final_url": final_url,
    }


_IND_SEQ = iter(range(0x1000, 0x2000))


def _ind(kit_id: uuid.UUID, type_: IndicatorType, value: str) -> Indicator:
    return Indicator(id=_uid(next(_IND_SEQ)), kit_id=kit_id, type=type_, value=value)


def _build_pin_corpus(db: Session) -> None:
    global _IND_SEQ
    _IND_SEQ = iter(range(0x1000, 0x2000))
    analyzed = KitStatus.ANALYZED

    def kit(kid, url, tlsh=None, status=analyzed):
        db.add(Kit(id=kid, source_url=url, tlsh=tlsh, status=status,
                   sha256=f"{kid.int:064x}"))

    kit(S, "https://login.attacker.test/a", "T_S")
    kit(K1, "https://www.k1.test/", "T_K1")
    kit(K2, "https://www.k2.test/", "T_K2")
    kit(K3, "https://sso.attacker.test/b")
    kit(K4, "https://www.k4.test/")
    kit(K5, "https://www.k5.test/")
    kit(K6, "https://www.k6.test/", "T_K6")
    kit(K7, "https://www.k7.test/", "T_K7", status=KitStatus.PENDING)
    kit(K8, "https://www.k8.test/")
    kit(K9, "https://www.k9.test/", "BAD")
    kit(K10, "https://www.k10.test/")
    kit(K11, "https://www.k11.test/")
    kit(K12, "https://www.k12.test/", "T_K12")
    db.flush()

    kind = IndicatorType
    db.add_all([
        # Subject: a duplicated (type, value) key exercises which
        # indicator id is reported as the subject side of a match.
        _ind(S, kind.TELEGRAM_BOT_TOKEN, "123456:AbCdEf"),
        _ind(S, kind.EMAIL, "drop@attacker.test"),
        _ind(S, kind.DOMAIN, "cdn.shared.test"),
        _ind(S, kind.DOMAIN, "CDN.shared.test"),
        _ind(S, kind.BASE64_BLOCK, "QUFBQQ=="),
        # K1: same bot token, different case.
        _ind(K1, kind.TELEGRAM_BOT_TOKEN, "123456:abcdef"),
        # K4: weak domain only → exactly the surface floor.
        _ind(K4, kind.DOMAIN, "cdn.shared.test"),
        # K5: base64 only → below the floor.
        _ind(K5, kind.BASE64_BLOCK, "QUFBQQ=="),
        # K6: same value, different type → no match.
        _ind(K6, kind.C2_URL, "drop@attacker.test"),
        # K7: pending kit with the bot token → never a candidate.
        _ind(K7, kind.TELEGRAM_BOT_TOKEN, "123456:AbCdEf"),
        # K8 / K11 share an email nobody else has.
        _ind(K8, kind.EMAIL, "ops@k8.test"),
        _ind(K11, kind.EMAIL, "OPS@k8.test"),
        # K10: value contains the subject's as a substring → no match.
        _ind(K10, kind.EMAIL, "xdrop@attacker.test"),
    ])

    def result(kid, type_, data):
        db.add(AnalysisResult(kit_id=kid, analysis_type=type_, result_data=data))

    yara_t, redir_t = AnalysisType.YARA_SCAN, AnalysisType.REDIRECT_CHAIN
    result(S, yara_t, _yara("PhishKit_A", "PhishKit_B"))
    result(S, redir_t, _redirect("https://relay1.test/r", final_url="https://relay2.test/x"))
    result(K2, yara_t, _yara("PhishKit_A"))
    result(K3, redir_t, _redirect("https://relay1.test/other"))
    result(K8, yara_t, _yara("PhishKit_B", "PhishKit_A", "Other_Rule"))
    result(K8, redir_t, _redirect("http://relay2.test/", final_url="https://RELAY1.test/z"))
    # K9: malformed YARA blob (no usable rule names); redirect only via
    # an upper-case final URL.
    result(K9, yara_t, {"matches": [{"tags": []}, "PhishKit_A", {"rule": ""}]})
    result(K9, redir_t, {"hops": ["junk", {"location": "/relative"}],
                   "final_url": "HTTPS://RELAY2.TEST/x"})
    # K10: prefilter near misses — a rule and a host that merely contain
    # the subject's as a substring.
    result(K10, yara_t, _yara("PhishKit_AB"))
    result(K10, redir_t, _redirect("https://xrelay1.test/"))
    # K12: result_data that isn't a dict.
    result(K12, yara_t, ["PhishKit_A"])
    db.flush()

    db.add_all([
        Actor(id=A1, name="Actor One"),
        Actor(id=A2, name="ACTOR-0002", auto_generated=True),
        Actor(id=A3, name="Actor Three"),
        Actor(id=A4, name="Actor Four"),
        Family(id=F1, name="Family One"),
        Family(id=F2, name="Family Two"),
        Campaign(id=C1, name="Campaign One"),
        Campaign(id=C2, name="Campaign Two"),
        Campaign(id=C3, name="Campaign Three", auto_generated=True),
    ])
    db.flush()
    db.execute(kit_actors.insert(), [
        {"kit_id": K1, "actor_id": A1},
        {"kit_id": K2, "actor_id": A1},
        {"kit_id": K5, "actor_id": A2},
        {"kit_id": K6, "actor_id": A3},
        {"kit_id": K7, "actor_id": A4},
    ])
    db.execute(family_kits.insert(), [
        {"family_id": F1, "kit_id": K1},
        {"family_id": F1, "kit_id": K3},
        {"family_id": F2, "kit_id": K9},
    ])
    db.execute(campaign_kits.insert(), [
        {"campaign_id": C1, "kit_id": K2},
        {"campaign_id": C2, "kit_id": K4},
        {"campaign_id": C3, "kit_id": K4},
    ])
    db.commit()


@pytest.fixture()
def pin_engine(fake_tlsh) -> Iterator[Engine]:
    engine = _make_engine()
    with Session(engine) as db:
        _build_pin_corpus(db)
    yield engine
    engine.dispose()


def _score_kit(engine: Engine, kit_id: uuid.UUID) -> dict:
    with Session(engine) as db:
        return PhishMatchScorer(db).score_kit(kit_id).as_dict()


def _suggest(engine: Engine, entity_type: str, entity_id: uuid.UUID, limit: int = 20):
    with Session(engine) as db:
        return PhishMatchScorer(db).suggest_kits_for_entity(
            entity_type=entity_type, entity_id=entity_id, limit=limit,
        )


# ---------------------------------------------------------------------------
# Output pin
# ---------------------------------------------------------------------------

_EXPECTED = json.loads(
    (Path(__file__).parent / "phishmatch_pin_expected.json").read_text(),
)

_PIN_CALLS = {
    "score_S": lambda e: _score_kit(e, S),
    "score_K8": lambda e: _score_kit(e, K8),
    "score_K11": lambda e: _score_kit(e, K11),
    "score_K6": lambda e: _score_kit(e, K6),
    "score_missing": lambda e: _score_kit(e, MISSING),
    "suggest_A1": lambda e: _suggest(e, "actor", A1),
    "suggest_A1_limit1": lambda e: _suggest(e, "actor", A1, limit=1),
    "suggest_F1": lambda e: _suggest(e, "family", F1),
    "suggest_C2": lambda e: _suggest(e, "campaign", C2),
    "suggest_A4": lambda e: _suggest(e, "actor", A4),
    "suggest_missing": lambda e: _suggest(e, "actor", MISSING),
}


@pytest.mark.parametrize("case", sorted(_PIN_CALLS))
def test_output_matches_pinned_payload(pin_engine, case):
    """Byte-for-byte: same values, same key order, same list order."""
    actual = _PIN_CALLS[case](pin_engine)
    assert json.dumps(actual, indent=1) == json.dumps(_EXPECTED[case], indent=1)


def test_pin_covers_every_null_reason(pin_engine):
    """Guard the fixture itself: each early-out branch is exercised."""
    reasons = {
        _EXPECTED[c]["no_matches_reason"]
        for c in _EXPECTED if c.startswith("score_")
    }
    assert reasons == {
        None,
        "kit_not_found",
        "no_signal_overlap_with_any_analyzed_kit",
        "signal_overlap_found_but_no_attributed_entities",
    }


def test_pinned_headline_scores(pin_engine):
    """The scores a reviewer can check by hand against the weights."""
    by_name = {
        c["entity_name"]: c["score"]
        for kind in ("actors", "families", "campaigns")
        for c in _score_kit(pin_engine, S)[kind]
    }
    assert by_name == {
        "Actor One": 70.0,       # K1: TLSH dist 10 (40) + bot token (30)
        "Family One": 70.0,      # K1 again; K3 only adds evidence
        "Family Two": 5.0,       # K9: one shared redirect host
        "Campaign One": 29.0,    # K2: TLSH dist 90 (20) + one YARA rule (9)
        "Campaign Two": 5.0,     # K4: one shared domain — the surface floor
        "Campaign Three": 5.0,
    }


# ---------------------------------------------------------------------------
# Query count
# ---------------------------------------------------------------------------


def _build_scaled_corpus(db: Session, n: int) -> None:
    """``n`` analyzed kits that all overlap with kit 0 on every signal.

    Worst case for the row-at-a-time scorer: every kit is a candidate,
    every kit belongs to an entity.  Entity counts grow with ``n`` too.
    """
    kind = IndicatorType
    for i in range(n):
        kid = _uid(0x10000 + i)
        db.add(Kit(id=kid, source_url=f"https://kit{i}.scaled.test/",
                   tlsh=f"T_scaled_{i}", status=KitStatus.ANALYZED,
                   sha256=f"{i:064x}"))
        db.add_all([
            Indicator(kit_id=kid, type=kind.TELEGRAM_BOT_TOKEN, value="999:shared"),
            Indicator(kit_id=kid, type=kind.EMAIL, value=f"u{i}@scaled.test"),
            Indicator(kit_id=kid, type=kind.DOMAIN, value=f"d{i % 3}.scaled.test"),
        ])
        db.add(AnalysisResult(kit_id=kid, analysis_type=AnalysisType.YARA_SCAN,
                              result_data=_yara("Shared_Rule", f"Rule_{i % 4}")))
        db.add(AnalysisResult(kit_id=kid, analysis_type=AnalysisType.REDIRECT_CHAIN,
                              result_data=_redirect(f"https://hop{i % 2}.scaled.test/")))
    db.flush()
    for j in range(n // 2):
        db.add(Actor(id=_uid(0x20000 + j), name=f"Scaled Actor {j}"))
    for j in range(n // 3):
        db.add(Family(id=_uid(0x30000 + j), name=f"Scaled Family {j}"))
    for j in range(n // 4):
        db.add(Campaign(id=_uid(0x40000 + j), name=f"Scaled Campaign {j}"))
    db.flush()
    db.execute(kit_actors.insert(), [
        {"kit_id": _uid(0x10000 + i), "actor_id": _uid(0x20000 + i // 2)}
        for i in range(2 * (n // 2))
    ])
    db.execute(family_kits.insert(), [
        {"family_id": _uid(0x30000 + i // 3), "kit_id": _uid(0x10000 + i)}
        for i in range(3 * (n // 3))
    ])
    db.execute(campaign_kits.insert(), [
        {"campaign_id": _uid(0x40000 + i // 4), "kit_id": _uid(0x10000 + i)}
        for i in range(4 * (n // 4))
    ])
    db.commit()


def _queries_per_request(n: int) -> dict[str, int]:
    engine = _make_engine()
    with Session(engine) as db:
        _build_scaled_corpus(db, n)
    calls = {
        "score_kit": lambda db: PhishMatchScorer(db).score_kit(_uid(0x10000)),
        "suggest_actor": lambda db: PhishMatchScorer(db).suggest_kits_for_entity(
            "actor", _uid(0x20000)),
        "suggest_family": lambda db: PhishMatchScorer(db).suggest_kits_for_entity(
            "family", _uid(0x30000)),
    }
    counts = {}
    for name, call in calls.items():
        with Session(engine) as db, _count_queries(engine) as statements:
            result = call(db)
        assert result, f"{name} found nothing; the corpus should overlap everywhere"
        counts[name] = len(statements)
    engine.dispose()
    return counts


# Statements per request.  score_kit: subject kit, subject indicators,
# subject analysis results, every analyzed kit's (id, tlsh, source_url),
# indicators matching the subject's, result blobs mentioning the subject's
# YARA rules / redirect hosts, then junction rows + entities per entity
# type (3 x 2).  suggest: entity, its member kits, member indicators,
# member analysis results, the unattributed pool, matching indicators,
# matching blobs.  Candidates cost no statements of their own.  If one of
# these has to change, keep it independent of corpus size.
EXPECTED_QUERIES = {"score_kit": 12, "suggest_actor": 7, "suggest_family": 7}


def test_query_count_is_constant_in_corpus_size(fake_tlsh):
    small = _queries_per_request(8)
    large = _queries_per_request(48)
    assert small == large
    assert large == EXPECTED_QUERIES
