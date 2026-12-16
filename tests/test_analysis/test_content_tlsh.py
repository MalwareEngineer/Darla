"""Content TLSH for archive kits.

TLSH over a ZIP/TAR/RAR measures compressed bytes: two kits that differ
by one email address and one subject line land far apart, so similarity
search, campaign grouping and PhishMatch never relate archive variants.
``compute_content_tlsh`` hashes the extracted members instead.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from darla.analysis.extractor import ArchiveExtractor
from darla.analysis.hasher import compute_content_tlsh, compute_hashes, compute_tlsh_distance
from darla.config import Settings
from tests._fake_kits import build_kit_zip, kit_members, single_file_kit_members

pytest.importorskip("tlsh")

CAMPAIGN_THRESHOLD = Settings.model_fields["campaign_tlsh_threshold"].default
# Default ``threshold`` of GET /kits/{id}/similar and ``darla kits similar``.
SIMILAR_DEFAULT_THRESHOLD = 100

LAYOUTS = {
    "multi_file": kit_members,
    "single_file": single_file_kit_members,
}


def _content_tlsh_of(zip_path: Path, out_dir: Path) -> str | None:
    result = ArchiveExtractor().extract(str(zip_path), str(out_dir))
    assert not result.errors
    return compute_content_tlsh(out_dir, result.file_list)


def _variants(tmp_path: Path, layout: str) -> tuple[Path, Path]:
    members = LAYOUTS[layout]
    a = build_kit_zip(tmp_path / "a.zip", members("a@x.com", "Acme Login"))
    b = build_kit_zip(tmp_path / "b.zip", members("b@x.com", "Acme Portal"))
    return a, b


@pytest.mark.parametrize(
    ("layout", "beyond"),
    [("multi_file", CAMPAIGN_THRESHOLD), ("single_file", SIMILAR_DEFAULT_THRESHOLD)],
)
def test_archive_bytes_tlsh_does_not_relate_variants(tmp_path, layout, beyond) -> None:
    """The bug: whole-archive TLSH puts near-identical kits outside the
    campaign threshold, and a one-file kit even outside the ``/similar``
    default (guards that the fixtures really reproduce it)."""
    a, b = _variants(tmp_path, layout)
    distance = compute_tlsh_distance(compute_hashes(a).tlsh, compute_hashes(b).tlsh)
    assert distance is not None
    assert distance > beyond


@pytest.mark.parametrize("layout", list(LAYOUTS))
def test_content_tlsh_relates_near_identical_zip_variants(tmp_path, layout) -> None:
    a, b = _variants(tmp_path, layout)
    tlsh_a = _content_tlsh_of(a, tmp_path / "xa")
    tlsh_b = _content_tlsh_of(b, tmp_path / "xb")
    assert tlsh_a and tlsh_b
    assert compute_tlsh_distance(tlsh_a, tlsh_b) <= CAMPAIGN_THRESHOLD


def test_content_tlsh_ignores_member_order(tmp_path) -> None:
    members = kit_members()
    forward = build_kit_zip(tmp_path / "f.zip", members)
    backward = build_kit_zip(tmp_path / "r.zip", members, order=list(reversed(members)))
    assert _content_tlsh_of(forward, tmp_path / "xf") == _content_tlsh_of(
        backward, tmp_path / "xr",
    )


def test_content_tlsh_skips_binary_members(tmp_path) -> None:
    """Images and other binaries are compressed noise, like the archive
    itself: a re-branded logo must not move the hash."""
    one = build_kit_zip(tmp_path / "1.zip", kit_members(logo_seed="blue"))
    two = build_kit_zip(tmp_path / "2.zip", kit_members(logo_seed="red"))
    assert _content_tlsh_of(one, tmp_path / "x1") == _content_tlsh_of(two, tmp_path / "x2")


def test_content_tlsh_only_hashes_listed_members(tmp_path) -> None:
    """Later chain steps write derived files (``*.deob.js``,
    ``_external_js/``) into the extract dir; only archive members count."""
    zip_path = build_kit_zip(tmp_path / "k.zip")
    out = tmp_path / "x"
    result = ArchiveExtractor().extract(str(zip_path), str(out))
    before = compute_content_tlsh(out, result.file_list)

    (out / "acme-login/assets/app.deob.js").write_text("var deobfuscated = 1;\n" * 50)
    (out / "_external_js").mkdir()
    (out / "_external_js/cdn.js").write_text("window.cdnLoaded = true;\n" * 50)

    assert compute_content_tlsh(out, result.file_list) == before


def test_content_tlsh_strips_leading_dot_slash(tmp_path) -> None:
    """TAR members are often ``./index.php``; the same files zipped
    without the prefix must hash the same."""
    members = kit_members()
    plain = build_kit_zip(tmp_path / "p.zip", members)
    dotted = build_kit_zip(
        tmp_path / "d.zip", {f"./{name}": data for name, data in members.items()},
    )
    assert _content_tlsh_of(plain, tmp_path / "xp") == _content_tlsh_of(dotted, tmp_path / "xd")


def test_content_tlsh_reads_members_with_backslash_names(tmp_path) -> None:
    """Windows-built ZIPs can carry ``dir\\file.php`` names; on POSIX the
    extractor writes them verbatim, so they must be read verbatim."""
    page = kit_members()["acme-login/index.html"]
    zip_path = build_kit_zip(tmp_path / "win.zip", {"acme-login\\index.html": page})
    plain = build_kit_zip(tmp_path / "plain.zip", {"index.html": page})
    assert _content_tlsh_of(zip_path, tmp_path / "xw") == _content_tlsh_of(plain, tmp_path / "xp")


def test_content_tlsh_none_when_too_little_text(tmp_path) -> None:
    zip_path = build_kit_zip(
        tmp_path / "tiny.zip",
        {"a.txt": b"hi", "logo.png": kit_members()["acme-login/assets/logo.png"]},
    )
    assert _content_tlsh_of(zip_path, tmp_path / "xt") is None


def test_content_tlsh_none_for_empty_member_list(tmp_path) -> None:
    assert compute_content_tlsh(tmp_path, []) is None
