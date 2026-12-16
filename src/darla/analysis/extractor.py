"""Archive extraction with security protections."""

import tarfile
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from darla.analysis.hasher import compute_content_tlsh

# Suffixes ``extract_archive`` treats as archives (any suffix, so
# ``kit.tar.gz`` matches via ``.gz``).
ARCHIVE_EXTENSIONS = frozenset({".zip", ".tar", ".gz", ".tgz", ".bz2", ".rar"})


def is_archive_path(path: str | Path) -> bool:
    """True when *path* has an archive suffix — the kits that get a
    content TLSH instead of a TLSH of their file bytes."""
    return bool({s.lower() for s in Path(path).suffixes} & ARCHIVE_EXTENSIONS)


def archive_content_tlsh(archive_path: str | Path) -> str | None:
    """Content TLSH of *archive_path*, as ``extract_archive`` stores it.

    Extracts into a throwaway directory (never the kit's extract dir,
    which holds derived files from later chain steps) and hashes the
    members.  Used to backfill kits analyzed before content TLSH.
    """
    with tempfile.TemporaryDirectory(prefix="darla-tlsh-") as tmp:
        result = ArchiveExtractor().extract(str(archive_path), tmp)
        return compute_content_tlsh(tmp, result.file_list)


@dataclass
class ExtractionResult:
    extracted_dir: str
    file_list: list[str] = field(default_factory=list)
    file_count: int = 0
    total_size: int = 0
    errors: list[str] = field(default_factory=list)


MAX_EXTRACTED_SIZE = 500 * 1024 * 1024  # 500 MB total
MAX_FILE_COUNT = 10_000
MAX_SINGLE_FILE = 50 * 1024 * 1024  # 50 MB per file
_COPY_CHUNK = 1024 * 1024


class _SizeLimitError(Exception):
    """A member decompressed past the byte limit it was given."""


def _is_within(target: Path, root: Path) -> bool:
    """Path-component containment.  A string-prefix test let
    ``../<root-name>-evil/x`` through: ``/x/kit-1-evil`` starts with
    ``/x/kit-1``."""
    return target.is_relative_to(root)


def _copy_capped(src, target: Path, limit: int) -> int:
    """Stream binary file object *src* into *target*, reading at most
    *limit* + 1 bytes.

    Archive headers declare sizes the attacker chooses, so limits are
    enforced on the bytes actually decompressed, in bounded chunks —
    never ``src.read()`` of a whole member.  On any failure the partial
    file is removed.  Returns the bytes written.
    """
    written = 0
    try:
        with open(target, "wb") as dst:
            while chunk := src.read(min(_COPY_CHUNK, limit - written + 1)):
                written += len(chunk)
                if written > limit:
                    raise _SizeLimitError
                dst.write(chunk)
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return written


class ArchiveExtractor:
    """Extract archive files with path traversal protection and size limits."""

    def extract(self, archive_path: str, output_dir: str) -> ExtractionResult:
        """Extract an archive to the output directory.

        Supports: .zip, .tar.gz, .tar.bz2, .tgz, .tar
        """
        archive_path_obj = Path(archive_path)
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        suffix = archive_path_obj.suffix.lower()
        suffixes = "".join(s.lower() for s in archive_path_obj.suffixes[-2:])

        if suffix == ".zip":
            return self._extract_zip(archive_path, output_dir)
        elif suffixes in (".tar.gz", ".tar.bz2") or suffix in (".tgz", ".tar"):
            return self._extract_tar(archive_path, output_dir)
        elif suffix == ".rar":
            return self._extract_rar(archive_path, output_dir)
        else:
            return ExtractionResult(
                extracted_dir=output_dir,
                errors=[f"Unsupported archive format: {suffix}"],
            )

    @staticmethod
    def _write_member(result: ExtractionResult, name: str, target: Path, open_src) -> bool:
        """Extract one member via ``open_src()``; False once the archive's
        total budget is spent (stop), True otherwise (next member).

        A member that is oversized, corrupt or unreadable is skipped and
        recorded — it must not cost the rest of the kit, which is what a
        failed CRC used to do.
        """
        budget = MAX_EXTRACTED_SIZE - result.total_size
        limit = min(MAX_SINGLE_FILE, budget)
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open_src() as src:
                written = _copy_capped(src, target, limit)
        except _SizeLimitError:
            if budget <= MAX_SINGLE_FILE:
                result.errors.append("Total extraction size exceeded")
                return False
            result.errors.append(
                f"Skipped oversized file: {name} (over {MAX_SINGLE_FILE} bytes)"
            )
            return True
        except Exception as e:
            result.errors.append(f"Skipped unreadable member {name}: {e}")
            return True

        result.file_list.append(name)
        result.file_count += 1
        result.total_size += written
        return True

    def _extract_zip(self, archive_path: str, output_dir: str) -> ExtractionResult:
        result = ExtractionResult(extracted_dir=output_dir)
        output_path = Path(output_dir).resolve()

        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    if result.file_count >= MAX_FILE_COUNT:
                        result.errors.append("Max file count exceeded")
                        break

                    # Path traversal check
                    target = (output_path / info.filename).resolve()
                    if not _is_within(target, output_path):
                        result.errors.append(
                            f"Skipped path traversal attempt: {info.filename}"
                        )
                        continue

                    # Skip directories
                    if info.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue

                    # Size checks
                    if info.file_size > MAX_SINGLE_FILE:
                        result.errors.append(
                            f"Skipped oversized file: {info.filename} "
                            f"({info.file_size} bytes)"
                        )
                        continue
                    if result.total_size + info.file_size > MAX_EXTRACTED_SIZE:
                        result.errors.append("Total extraction size exceeded")
                        break

                    # Declared sizes above are only a cheap early skip;
                    # the real cap is on the bytes decompressed.
                    if not self._write_member(
                        result, info.filename, target, lambda info=info: zf.open(info)
                    ):
                        break

        except zipfile.BadZipFile as e:
            result.errors.append(f"Bad ZIP file: {e}")
        except Exception as e:
            result.errors.append(f"ZIP extraction error: {e}")

        return result

    def _extract_tar(self, archive_path: str, output_dir: str) -> ExtractionResult:
        result = ExtractionResult(extracted_dir=output_dir)
        output_path = Path(output_dir).resolve()

        try:
            with tarfile.open(archive_path, "r:*") as tf:
                for member in tf.getmembers():
                    if result.file_count >= MAX_FILE_COUNT:
                        result.errors.append("Max file count exceeded")
                        break

                    # Path traversal check
                    target = (output_path / member.name).resolve()
                    if not _is_within(target, output_path):
                        result.errors.append(
                            f"Skipped path traversal attempt: {member.name}"
                        )
                        continue

                    # Skip symlinks and special files
                    if member.issym() or member.islnk():
                        result.errors.append(
                            f"Skipped symlink: {member.name}"
                        )
                        continue

                    if member.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue

                    if not member.isfile():
                        continue

                    # Size checks
                    if member.size > MAX_SINGLE_FILE:
                        result.errors.append(
                            f"Skipped oversized file: {member.name}"
                        )
                        continue
                    if result.total_size + member.size > MAX_EXTRACTED_SIZE:
                        result.errors.append("Total extraction size exceeded")
                        break

                    if not self._write_member(
                        result, member.name, target,
                        lambda member=member: tf.extractfile(member),
                    ):
                        break

        except tarfile.TarError as e:
            result.errors.append(f"TAR extraction error: {e}")
        except Exception as e:
            result.errors.append(f"Extraction error: {e}")

        return result

    def _extract_rar(self, archive_path: str, output_dir: str) -> ExtractionResult:
        result = ExtractionResult(extracted_dir=output_dir)

        try:
            import rarfile

            output_path = Path(output_dir).resolve()

            with rarfile.RarFile(archive_path, "r") as rf:
                for info in rf.infolist():
                    if result.file_count >= MAX_FILE_COUNT:
                        result.errors.append("Max file count exceeded")
                        break

                    if info.is_dir():
                        continue

                    target = (output_path / info.filename).resolve()
                    if not _is_within(target, output_path):
                        result.errors.append(
                            f"Skipped path traversal attempt: {info.filename}"
                        )
                        continue

                    if info.file_size > MAX_SINGLE_FILE:
                        result.errors.append(
                            f"Skipped oversized file: {info.filename}"
                        )
                        continue
                    if result.total_size + info.file_size > MAX_EXTRACTED_SIZE:
                        result.errors.append("Total extraction size exceeded")
                        break

                    if not self._write_member(
                        result, info.filename, target, lambda info=info: rf.open(info)
                    ):
                        break

        except ImportError:
            result.errors.append("rarfile package not installed")
        except Exception as e:
            result.errors.append(f"RAR extraction error: {e}")

        return result
