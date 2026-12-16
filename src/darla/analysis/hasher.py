"""File hashing — SHA256, MD5, SHA1, and TLSH (optional)."""

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path


@dataclass
class HashResult:
    sha256: str
    md5: str
    sha1: str
    tlsh: str | None
    file_size: int


def compute_hashes(filepath: str | Path, tlsh_min_size: int = 50) -> HashResult:
    """Compute all hashes for a file.

    TLSH requires a minimum of 50 bytes of data and is optional
    (the py-tlsh package requires C compilation).
    """
    filepath = Path(filepath)
    data = filepath.read_bytes()
    file_size = len(data)

    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()

    tlsh_hash = None
    if file_size >= tlsh_min_size:
        try:
            import tlsh

            tlsh_hash = tlsh.hash(data)
            if tlsh_hash == "TNULL" or tlsh_hash == "":
                tlsh_hash = None
        except ImportError:
            pass
        except Exception:
            pass

    return HashResult(
        sha256=sha256,
        md5=md5,
        sha1=sha1,
        tlsh=tlsh_hash,
        file_size=file_size,
    )


# Bytes sniffed for a NUL to tell binary members (images, fonts, nested
# archives) from text.  Same heuristic as ``file``/git's binary check.
_BINARY_SNIFF_BYTES = 8192


def _normalize_member(name: str) -> str:
    """``./a/b.php`` → ``a/b.php`` so TAR- and ZIP-built copies of a kit
    sort (and therefore hash) identically.  Backslashes are kept: on
    POSIX the extractor writes ``a\\b.php`` as one file of that name."""
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def compute_content_tlsh(
    root: str | Path,
    members: Iterable[str],
    tlsh_min_size: int = 50,
) -> str | None:
    """TLSH over the text content of an extracted archive.

    TLSH of a ZIP/TAR/RAR measures compressed bytes, so two kits that
    differ by one email address are as far apart as unrelated ones.
    This hashes what the archive *holds* instead: the text members in
    *members* (paths relative to *root*, as the extractor lists them),
    read in sorted path order and fed to one TLSH stream.

    Binary members (a NUL byte in the first 8 KiB: images, fonts,
    nested archives) are skipped — they are compressed noise too.
    Files in *root* that are not in *members* (derived output that later
    chain steps write next to the kit, e.g. ``*.deob.js`` or
    ``_external_js/``) are never read.

    Returns None when TLSH is unavailable or there is too little text.
    """
    try:
        import tlsh
    except ImportError:
        return None

    root_path = Path(root).resolve()
    digest = tlsh.Tlsh()
    total = 0
    for name in sorted({_normalize_member(m) for m in members}):
        path = (root_path / name).resolve()
        if not path.is_relative_to(root_path) or not path.is_file():
            continue
        data = path.read_bytes()
        if b"\x00" in data[:_BINARY_SNIFF_BYTES]:
            continue
        digest.update(data)
        total += len(data)

    if total < tlsh_min_size:
        return None
    try:
        digest.final()
        result = digest.hexdigest()
    except ValueError:
        return None
    if not result or result == "TNULL":
        return None
    return result


def compute_tlsh_distance(hash1: str, hash2: str) -> int | None:
    """Compute the TLSH distance between two hashes.

    Returns None if TLSH is unavailable or if the hashes are invalid
    (malformed, empty, incompatible versions, etc.).
    """
    try:
        import tlsh

        return tlsh.diff(hash1, hash2)
    except Exception:
        return None
