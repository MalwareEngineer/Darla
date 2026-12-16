"""``darla-admin kit backfill-tlsh`` — content TLSH for kits analyzed
before ``extract_archive`` started storing it.

Same harness as ``test_admin_cli.py``: sync tests, in-memory async
SQLite on a StaticPool, ``async_session_factory`` patched.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool
from typer.testing import CliRunner

from darla.admin.cli import app as darla_admin
from darla.analysis.extractor import ArchiveExtractor
from darla.analysis.hasher import compute_content_tlsh, compute_hashes, compute_tlsh_distance
from darla.config import Settings
from darla.models import AuditLog, Base
from darla.models.analysis_result import AnalysisResult, AnalysisType
from darla.models.kit import Kit, KitStatus
from tests._fake_kits import build_kit_zip, single_file_kit_members

pytest.importorskip("tlsh")

CAMPAIGN_THRESHOLD = Settings.model_fields["campaign_tlsh_threshold"].default


@pytest.fixture
def kit_db():
    pytest.importorskip("aiosqlite")
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )

    async def _create():
        async with engine.begin() as conn:
            await conn.run_sync(
                Base.metadata.create_all,
                tables=[Kit.__table__, AnalysisResult.__table__, AuditLog.__table__],
            )

    asyncio.run(_create())
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    with patch("darla.admin._helpers.async_session_factory", factory):
        yield factory
    asyncio.run(engine.dispose())


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


def _seed(factory, path: Path, *, tlsh: str | None = "from-file") -> uuid.UUID:
    """A kit analyzed the old way: Kit.tlsh and the HASH result hold the
    TLSH of the file bytes (``tlsh=None`` for a kit that never got one)."""
    hashes = compute_hashes(path) if path.exists() else None
    stored = (hashes.tlsh if hashes else None) if tlsh == "from-file" else tlsh
    kit_id = uuid.uuid4()

    async def _go():
        async with factory() as s:
            s.add(Kit(
                id=kit_id, source_url=f"file://{path.name}", local_path=str(path),
                status=KitStatus.ANALYZED, chain_depth=0,
                sha256=hashes.sha256 if hashes else None, tlsh=stored,
            ))
            await s.flush()
            if stored is not None:
                s.add(AnalysisResult(
                    id=uuid.uuid4(), kit_id=kit_id, analysis_type=AnalysisType.HASH,
                    result_data={"sha256": hashes.sha256 if hashes else None, "tlsh": stored},
                ))
            await s.commit()

    asyncio.run(_go())
    return kit_id


@dataclass
class _Row:
    tlsh: str | None
    hash_data: dict | None


def _row(factory, kit_id: uuid.UUID) -> _Row:
    async def _go():
        async with factory() as s:
            kit = await s.get(Kit, kit_id)
            hr = await s.scalar(select(AnalysisResult).where(
                AnalysisResult.kit_id == kit_id,
                AnalysisResult.analysis_type == AnalysisType.HASH,
            ))
            return _Row(kit.tlsh, dict(hr.result_data) if hr else None)
    return asyncio.run(_go())


def _content_tlsh(zip_path: Path, out: Path) -> str:
    result = ArchiveExtractor().extract(str(zip_path), str(out))
    return compute_content_tlsh(out, result.file_list)


@pytest.fixture
def kits(tmp_path, kit_db):
    a = build_kit_zip(tmp_path / "a.zip", single_file_kit_members("a@x.com", "Acme Login"))
    b = build_kit_zip(tmp_path / "b.zip", single_file_kit_members("b@x.com", "Acme Portal"))
    page = tmp_path / "page.html"
    page.write_text(single_file_kit_members()["acme-login/index.php"].decode())
    return {
        "a": _seed(kit_db, a),
        "b": _seed(kit_db, b),
        "html": _seed(kit_db, page),
        "missing": _seed(kit_db, tmp_path / "gone.zip", tlsh=compute_hashes(a).tlsh),
        "unhashed": _seed(kit_db, a, tlsh=None),
        "paths": {"a": a, "b": b},
    }


def test_backfill_gives_archive_kits_content_tlsh(kit_db, kits, runner, tmp_path) -> None:
    before = _row(kit_db, kits["a"])

    result = runner.invoke(darla_admin, ["kit", "backfill-tlsh"])

    assert result.exit_code == 0, result.output
    after_a, after_b = _row(kit_db, kits["a"]), _row(kit_db, kits["b"])
    assert after_a.tlsh == _content_tlsh(kits["paths"]["a"], tmp_path / "xa")
    assert compute_tlsh_distance(after_a.tlsh, after_b.tlsh) <= CAMPAIGN_THRESHOLD
    assert after_a.hash_data["tlsh"] == after_a.tlsh
    assert after_a.hash_data["archive_tlsh"] == before.tlsh
    assert "updated=2" in result.output


def test_backfill_skips_non_archive_missing_and_unhashed_kits(kit_db, kits, runner) -> None:
    before = {k: _row(kit_db, kits[k]) for k in ("html", "missing", "unhashed")}

    result = runner.invoke(darla_admin, ["kit", "backfill-tlsh"])

    assert result.exit_code == 0, result.output
    for key, row in before.items():
        assert _row(kit_db, kits[key]) == row, key
    assert "missing_file=1" in result.output


def test_backfill_dry_run_writes_nothing(kit_db, kits, runner) -> None:
    before = _row(kit_db, kits["a"])

    result = runner.invoke(darla_admin, ["kit", "backfill-tlsh", "--dry-run"])

    assert result.exit_code == 0, result.output
    assert "updated=2" in result.output
    assert _row(kit_db, kits["a"]) == before
    # The label must survive Rich, which swallows "[dry-run]" as a markup
    # tag; without it a preview reads exactly like a real run.
    assert "[dry-run] archive kits:" in result.output


def test_backfill_real_run_is_not_labelled_dry_run(kit_db, kits, runner) -> None:
    result = runner.invoke(darla_admin, ["kit", "backfill-tlsh"])

    assert result.exit_code == 0, result.output
    assert "dry-run" not in result.output


def test_backfill_is_idempotent(kit_db, kits, runner) -> None:
    runner.invoke(darla_admin, ["kit", "backfill-tlsh"])
    first = _row(kit_db, kits["a"])

    result = runner.invoke(darla_admin, ["kit", "backfill-tlsh"])

    assert result.exit_code == 0, result.output
    assert "updated=0" in result.output
    assert "unchanged=2" in result.output
    assert _row(kit_db, kits["a"]) == first


def test_backfill_kit_id_limits_scope(kit_db, kits, runner) -> None:
    before_b = _row(kit_db, kits["b"])

    result = runner.invoke(darla_admin, ["kit", "backfill-tlsh", "--kit-id", str(kits["a"])])

    assert result.exit_code == 0, result.output
    assert _row(kit_db, kits["a"]).hash_data.get("archive_tlsh")
    assert _row(kit_db, kits["b"]) == before_b


def test_backfill_rejects_bad_kit_id(kit_db, runner) -> None:
    result = runner.invoke(darla_admin, ["kit", "backfill-tlsh", "--kit-id", "not-a-uuid"])
    assert result.exit_code == 2


def test_backfill_writes_audit_row(kit_db, kits, runner) -> None:
    runner.invoke(darla_admin, ["kit", "backfill-tlsh", "--dry-run"])

    async def _go():
        async with kit_db() as s:
            return list((await s.scalars(select(AuditLog))).all())

    rows = asyncio.run(_go())
    assert [r.path for r in rows] == ["kit.backfill-tlsh"]
    assert rows[0].status_code == 0
