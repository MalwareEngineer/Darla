"""ArchiveExtractor against hostile archives (kits are attacker-supplied).

Two bugs these pin:

* Containment was ``str(target).startswith(str(output_dir))``, so a member
  named ``../<dir>-evil/x`` resolved to a *sibling* of the kit directory
  and was written there.
* Members were read whole with ``src.read()`` and sizes were taken from
  the archive's own headers.  A 400 KB ZIP declaring a tiny size made the
  worker decompress 400 MB into memory before failing its CRC check —
  and that failure then aborted every remaining member.
"""

from __future__ import annotations

import io
import struct
import tarfile
import tracemalloc
import zipfile
from pathlib import Path

import pytest

from darla.analysis import extractor as extractor_mod
from darla.analysis.extractor import ArchiveExtractor


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


def _lie_about_size(path: Path, member_index: int, declared: int) -> None:
    """Rewrite one member's uncompressed size in both ZIP headers."""
    data = bytearray(path.read_bytes())
    local = cd = -1
    for _ in range(member_index + 1):
        local = data.find(b"PK\x03\x04", local + 1)
        cd = data.find(b"PK\x01\x02", cd + 1)
    struct.pack_into("<I", data, local + 22, declared)
    struct.pack_into("<I", data, cd + 24, declared)
    path.write_bytes(bytes(data))


def _files_under(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}


# ── ordinary kits still extract ────────────────────────────────────────


def test_zip_extracts_members_and_counts_real_bytes(tmp_path):
    members = {
        "kit/index.html": b"<form action=next.php>",
        "kit/next.php": b"<?php mail('a@b.tld','x','y'); ?>",
    }
    archive = _zip(tmp_path / "kit.zip", members)
    out = tmp_path / "out"
    result = ArchiveExtractor().extract(str(archive), str(out))

    assert result.errors == []
    assert sorted(result.file_list) == ["kit/index.html", "kit/next.php"]
    assert result.file_count == 2
    assert result.total_size == sum(len(d) for d in members.values())
    assert (out / "kit/next.php").read_bytes().startswith(b"<?php")


# ── containment ────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", [
    "../{dir}-evil/planted.txt",   # sibling sharing the dir-name prefix
    "../../planted.txt",
    "/tmp/darla-abs-planted.txt",
])
def test_zip_members_cannot_escape_output_dir(tmp_path, name):
    out = tmp_path / "kit-1234"
    archive = _zip(tmp_path / "evil.zip", {
        name.format(dir=out.name): b"outside",
        "ok.txt": b"inside",
    })
    result = ArchiveExtractor().extract(str(archive), str(out))

    assert _files_under(tmp_path) - {"evil.zip"} == {"kit-1234/ok.txt"}
    assert any("path traversal" in e for e in result.errors)


def test_tar_members_cannot_escape_output_dir(tmp_path):
    out = tmp_path / "kit-1234"
    archive = tmp_path / "evil.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        for name, data in {f"../{out.name}-evil/planted.txt": b"x", "ok.txt": b"y"}.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)

    result = ArchiveExtractor().extract(str(archive), str(out))

    assert _files_under(tmp_path) - {"evil.tar.gz"} == {"kit-1234/ok.txt"}
    assert any("path traversal" in e for e in result.errors)
    assert any("symlink" in e for e in result.errors)


# ── decompression bombs ────────────────────────────────────────────────


def test_zip_lying_size_does_not_decompress_into_memory(tmp_path):
    real = 64 * 1024 * 1024
    archive = _zip(tmp_path / "bomb.zip", {
        "a_payload.bin": b"\0" * real,
        "z_real_kit.php": b"<?php $to='exfil@evildomain.tld'; ?>",
    })
    _lie_about_size(archive, member_index=0, declared=1000)
    out = tmp_path / "out"

    tracemalloc.start()
    try:
        result = ArchiveExtractor().extract(str(archive), str(out))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert peak < 16 * 1024 * 1024, f"peak {peak / 2**20:.0f} MB for a 1000-byte member"
    assert not (out / "a_payload.bin").exists()
    # One bad member must not cost the rest of the kit.
    assert (out / "z_real_kit.php").exists()
    assert result.file_list == ["z_real_kit.php"]
    assert any("a_payload.bin" in e for e in result.errors)


def test_oversized_member_is_skipped_and_extraction_continues(tmp_path, monkeypatch):
    monkeypatch.setattr(extractor_mod, "MAX_SINGLE_FILE", 1024)
    archive = _zip(tmp_path / "kit.zip", {"big.js": b"x" * 4096, "small.js": b"y"})
    result = ArchiveExtractor().extract(str(archive), str(tmp_path / "out"))

    assert result.file_list == ["small.js"]
    assert any("oversized" in e for e in result.errors)


def test_total_budget_stops_extraction(tmp_path, monkeypatch):
    monkeypatch.setattr(extractor_mod, "MAX_EXTRACTED_SIZE", 1500)
    archive = _zip(tmp_path / "kit.zip", {
        "a.js": b"a" * 1000, "b.js": b"b" * 1000, "c.js": b"c",
    })
    result = ArchiveExtractor().extract(str(archive), str(tmp_path / "out"))

    assert result.file_list == ["a.js"]
    assert "Total extraction size exceeded" in result.errors


def test_copy_cap_is_enforced_on_actual_bytes(tmp_path):
    # Headers can lie in any format; the cap must hold on what is read.
    from darla.analysis.extractor import _copy_capped, _SizeLimitError

    target = tmp_path / "f"
    assert _copy_capped(io.BytesIO(b"x" * 10), target, limit=10) == 10
    with pytest.raises(_SizeLimitError):
        _copy_capped(io.BytesIO(b"x" * 11), target, limit=10)
    assert not target.exists(), "partial file must be removed"
