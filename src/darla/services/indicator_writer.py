"""Idempotent indicator writes for the analysis pipeline.

A kit's pipeline can run more than once: the Reanalyze button and
``darla reanalyze`` (``KitService.reanalyze``), the stalled-kit recovery
task restarting a chain from scratch, and Celery redelivering a step.
Every pipeline step that records indicators goes through
:class:`KitIndicatorWriter` so a re-run never adds a second copy of an
indicator the kit already holds.

An indicator is "already held" when the kit has one with the same type,
value, context and source file.  The same value found in two places
(two files, or a file and the OAuth lure URL) stays two rows, as the
extractor intends.

Existing rows are never touched, so an analyst's link from an indicator
to an actor (``ActorService.link_indicators``) survives a re-run, and a
re-run that fails part-way can't lose what the kit had.  The trade-off:
an indicator an earlier run found but a later run no longer finds (say,
after a pattern fix) is kept rather than removed.

Like ``observe_victim_email``, this never commits: the calling step's
transaction owns the commit.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from darla.models.indicator import Indicator, IndicatorType

_Key = tuple[IndicatorType, str, str | None, str | None]


class KitIndicatorWriter:
    """Adds indicators to one kit, skipping any the kit already holds.

    Build one per pipeline step (it reads the kit's current indicators
    once, then tracks what it adds), and add through it instead of
    ``db.add(Indicator(...))``.
    """

    def __init__(self, db: Session, kit_id: uuid.UUID):
        self.db = db
        self.kit_id = kit_id
        rows = db.execute(
            select(
                Indicator.type,
                Indicator.value,
                Indicator.context,
                Indicator.source_file,
            ).where(Indicator.kit_id == kit_id)
        ).all()
        self._held: set[_Key] = {
            (IndicatorType(t), v, c, s) for t, v, c, s in rows
        }

    def add(
        self,
        *,
        type: IndicatorType | str,
        value: str,
        confidence: int,
        context: str | None = None,
        source_file: str | None = None,
    ) -> bool:
        """Add the indicator unless the kit already holds it.

        Returns True when a row was added, False when it was a repeat.
        """
        kind = IndicatorType(type)
        key: _Key = (kind, value, context, source_file)
        if key in self._held:
            return False
        self._held.add(key)
        self.db.add(Indicator(
            type=kind,
            value=value,
            context=context,
            source_file=source_file,
            confidence=confidence,
            kit_id=self.kit_id,
        ))
        return True
