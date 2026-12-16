"""``darla-admin kit ...`` subcommands.

* ``backfill-tlsh`` — give archive kits analyzed before content TLSH
  their content TLSH.

Until ``extract_archive`` started storing it, ``Kit.tlsh`` for a
ZIP/TAR/RAR kit was the TLSH of the compressed archive, so near-identical
archive kits never showed up as similar.  New kits get a TLSH over their
extracted text members; this command recomputes it for existing ones from
the original upload (``Kit.local_path``) and rewrites ``Kit.tlsh`` plus the
HASH analysis result (``archive_tlsh`` keeps the old value).

Only kits that already have a TLSH and whose file is still on disk are
touched; HTML/URL kits are left alone (their TLSH already covers their
content).  Idempotent: a second run reports every kit ``unchanged``.

``GET /kits/{id}/similar``, TLSH search, PhishMatch and PhishDiff read
``Kit.tlsh`` live, so they pick the new values up at once.  Stored
SIMILARITY / POLYMORPHISM snapshots refresh when a kit is reanalyzed.
"""

from __future__ import annotations

import uuid
from collections import Counter

import typer
from rich.console import Console
from sqlalchemy import or_, select

from darla.admin._helpers import audited, run_async
from darla.models.analysis_result import AnalysisResult, AnalysisType
from darla.models.kit import Kit

app = typer.Typer(no_args_is_help=True, help="Maintain kit data.")
console = Console()

# Commit in batches so an interrupted run keeps what it already did.
_COMMIT_EVERY = 200


@app.command(name="backfill-tlsh")
def backfill_tlsh(
    kit_id: list[str] | None = typer.Option(
        None,
        "--kit-id",
        help="Only this kit (UUID); repeat for several.  Default: all archive kits.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Compute and report, but don't write to the DB.",
    ),
) -> None:
    """Replace archive-byte TLSH with content TLSH on existing archive kits."""
    try:
        kit_ids = [uuid.UUID(k) for k in kit_id or []]
    except ValueError as e:
        console.print(f"[red]invalid --kit-id: {e}[/red]")
        raise typer.Exit(2) from e
    run_async(_backfill_tlsh_impl(kit_ids, dry_run))


async def _backfill_tlsh_impl(kit_ids: list[uuid.UUID], dry_run: bool) -> None:
    from pathlib import Path

    from darla.analysis.extractor import (
        ARCHIVE_EXTENSIONS,
        archive_content_tlsh,
        is_archive_path,
    )
    from darla.tasks.analysis import apply_content_tlsh

    audit_args = {"kit_ids": [str(k) for k in kit_ids], "dry_run": dry_run}
    async with audited("kit.backfill-tlsh", audit_args) as ctx:
        db = ctx._db
        assert db is not None  # set by __aenter__

        q = select(Kit).where(
            Kit.tlsh.is_not(None),
            or_(*(Kit.local_path.ilike(f"%{ext}") for ext in sorted(ARCHIVE_EXTENSIONS))),
        ).order_by(Kit.created_at)
        if kit_ids:
            q = q.where(Kit.id.in_(kit_ids))
        kits = list((await db.scalars(q)).all())

        counts: Counter[str] = Counter()
        pending = 0
        for kit in kits:
            if not is_archive_path(kit.local_path):
                continue
            path = Path(kit.local_path)
            if not path.is_file():
                counts["missing_file"] += 1
                continue
            content_tlsh = archive_content_tlsh(path)
            if not content_tlsh:
                counts["no_text"] += 1
                continue
            if content_tlsh == kit.tlsh:
                counts["unchanged"] += 1
                continue
            counts["updated"] += 1
            if dry_run:
                continue
            hash_result = await db.scalar(select(AnalysisResult).where(
                AnalysisResult.kit_id == kit.id,
                AnalysisResult.analysis_type == AnalysisType.HASH,
            ))
            apply_content_tlsh(kit, hash_result, content_tlsh)
            pending += 1
            if pending >= _COMMIT_EVERY:
                await db.commit()
                pending = 0
        if not dry_run:
            await db.commit()

        # Escaped: Rich would otherwise eat "[dry-run]" as a markup tag.
        prefix = r"\[dry-run] " if dry_run else ""
        console.print(
            f"{prefix}archive kits: updated={counts['updated']} "
            f"unchanged={counts['unchanged']} no_text={counts['no_text']} "
            f"missing_file={counts['missing_file']}",
        )
        ctx.status = 0
