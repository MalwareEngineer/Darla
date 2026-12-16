"""``extract_archive`` gives archive kits a content TLSH.

``compute_hashes`` runs before extraction, so for ZIP/TAR/RAR kits it can
only hash the compressed archive.  Once the members are on disk,
``extract_archive`` replaces ``Kit.tlsh`` with a TLSH over their text so
every consumer (``/similar``, TLSH search, campaign auto-assign,
PhishMatch, PhishDiff, polymorphism) compares kit *content*.  SHA256/MD5/
SHA1 stay those of the uploaded file.  The HASH analysis result follows
``Kit.tlsh`` (the UI shows it, analysts paste it into TLSH search) and
keeps the archive's own TLSH as ``archive_tlsh``.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from darla.analysis.hasher import compute_hashes, compute_tlsh_distance
from darla.config import Settings
from darla.models.analysis_result import AnalysisResult
from darla.models.kit import Kit
from darla.tasks import analysis as analysis_module
from tests._fake_kits import build_kit_zip, fake_logo_png, single_file_kit_members

pytest.importorskip("tlsh")

CAMPAIGN_THRESHOLD = Settings.model_fields["campaign_tlsh_threshold"].default


@dataclass
class _StubKit:
    id: uuid.UUID
    local_path: str
    sha256: str | None = None
    md5: str | None = None
    tlsh: str | None = None
    status: Any = None
    error_message: str | None = None


@dataclass
class _StubHashResult:
    result_data: dict = field(default_factory=dict)


class _StubQuery:
    def __init__(self, obj):
        self._obj = obj

    def filter(self, *_args, **_kwargs):
        return self

    def first(self):
        return self._obj


class _StubDB:
    """Just the session surface ``extract_archive`` touches."""

    def __init__(self, kit: _StubKit, hash_result: _StubHashResult | None):
        self.kit = kit
        self.hash_result = hash_result

    def query(self, model):
        if model is Kit:
            return _StubQuery(self.kit)
        if model is AnalysisResult:
            return _StubQuery(self.hash_result)
        raise AssertionError(f"unexpected query on {model}")

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


@pytest.fixture
def run_extract(tmp_path, monkeypatch):
    """Run ``extract_archive`` for a hashed kit; returns (kit, hash_result)."""
    monkeypatch.setattr(
        analysis_module, "get_settings",
        lambda: SimpleNamespace(kit_extract_dir=str(tmp_path / "extracted")),
    )
    monkeypatch.setattr(analysis_module, "upsert_analysis_result", lambda db, **kw: None)

    def _hashed_kit(zip_path: Path) -> tuple[_StubKit, _StubHashResult]:
        hashes = compute_hashes(zip_path)
        kit = _StubKit(
            id=uuid.uuid4(), local_path=str(zip_path),
            sha256=hashes.sha256, md5=hashes.md5, tlsh=hashes.tlsh,
        )
        hash_result = _StubHashResult({
            "sha256": hashes.sha256, "md5": hashes.md5, "sha1": hashes.sha1,
            "tlsh": hashes.tlsh, "file_size": hashes.file_size,
        })
        return kit, hash_result

    def _run(zip_path: Path, kit=None, hash_result=None):
        if kit is None:
            kit, hash_result = _hashed_kit(zip_path)
        db = _StubDB(kit, hash_result)
        monkeypatch.setattr(analysis_module, "get_sync_db", lambda: db)
        out = analysis_module.extract_archive.run(
            {"kit_id": str(kit.id), "filepath": str(zip_path)},
        )
        assert out.get("status") != "failed", out
        return kit, hash_result

    return _run


def _variant(tmp_path: Path, name: str, recipient: str, subject: str) -> Path:
    return build_kit_zip(tmp_path / f"{name}.zip", single_file_kit_members(recipient, subject))


def test_near_identical_zip_kits_land_within_campaign_threshold(tmp_path, run_extract) -> None:
    a = _variant(tmp_path, "a", "a@x.com", "Acme Login")
    b = _variant(tmp_path, "b", "b@x.com", "Acme Portal")

    kit_a, _ = run_extract(a)
    kit_b, _ = run_extract(b)

    assert compute_tlsh_distance(kit_a.tlsh, kit_b.tlsh) <= CAMPAIGN_THRESHOLD


def test_cryptographic_hashes_stay_those_of_the_upload(tmp_path, run_extract) -> None:
    zip_path = _variant(tmp_path, "a", "a@x.com", "Acme Login")
    upload = compute_hashes(zip_path)

    kit, _ = run_extract(zip_path)

    assert kit.sha256 == upload.sha256
    assert kit.md5 == upload.md5
    assert kit.tlsh != upload.tlsh


def test_hash_result_follows_kit_tlsh_and_keeps_archive_tlsh(tmp_path, run_extract) -> None:
    zip_path = _variant(tmp_path, "a", "a@x.com", "Acme Login")
    archive_tlsh = compute_hashes(zip_path).tlsh

    kit, hash_result = run_extract(zip_path)

    assert hash_result.result_data["tlsh"] == kit.tlsh
    assert hash_result.result_data["archive_tlsh"] == archive_tlsh
    assert hash_result.result_data["sha256"] == kit.sha256


def test_rerun_keeps_the_original_archive_tlsh(tmp_path, run_extract) -> None:
    """Reanalysis skips ``compute_hashes`` (sha256 + tlsh already set)
    and re-runs extraction: ``archive_tlsh`` must not become the content
    TLSH from the first run."""
    zip_path = _variant(tmp_path, "a", "a@x.com", "Acme Login")
    archive_tlsh = compute_hashes(zip_path).tlsh

    kit, hash_result = run_extract(zip_path)
    content_tlsh = kit.tlsh
    run_extract(zip_path, kit=kit, hash_result=hash_result)

    assert kit.tlsh == content_tlsh
    assert hash_result.result_data["archive_tlsh"] == archive_tlsh


def test_archive_without_text_keeps_archive_tlsh(tmp_path, run_extract) -> None:
    zip_path = build_kit_zip(tmp_path / "img.zip", {"logo.png": fake_logo_png()})
    archive_tlsh = compute_hashes(zip_path).tlsh

    kit, hash_result = run_extract(zip_path)

    assert kit.tlsh == archive_tlsh
    assert hash_result.result_data["tlsh"] == archive_tlsh
    assert "archive_tlsh" not in hash_result.result_data


def test_non_archive_kit_keeps_raw_tlsh(tmp_path, run_extract) -> None:
    page = tmp_path / "page.html"
    page.write_text(single_file_kit_members()["acme-login/index.php"].decode())
    raw_tlsh = compute_hashes(page).tlsh

    kit, hash_result = run_extract(page)

    assert kit.tlsh == raw_tlsh
    assert hash_result.result_data["tlsh"] == raw_tlsh
