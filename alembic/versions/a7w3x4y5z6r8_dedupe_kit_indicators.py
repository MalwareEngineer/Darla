"""remove indicators duplicated by re-analysis

Until the pipeline wrote indicators through ``KitIndicatorWriter``,
every re-run of a kit (Reanalyze, ``darla reanalyze``, stalled-kit
recovery) inserted another full copy of the kit's indicators.

This removes those copies.  Within one kit, rows with the same type,
value, context and source file are one indicator; the row kept is the
analyst-linked one if any (``actor_id`` set), otherwise the oldest.  A
row linked to an actor is never deleted, so no attribution is lost.

Revision ID: a7w3x4y5z6r8
Revises: z6v2w3x4y5q7
Create Date: 2026-12-16
"""
from typing import Sequence, Union

from alembic import op

revision: str = "a7w3x4y5z6r8"
down_revision: Union[str, None] = "z6v2w3x4y5q7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # PARTITION BY groups NULL context / source_file values together,
    # which is what "the same indicator" means here.
    op.execute(
        """
        DELETE FROM indicators
        WHERE id IN (
            SELECT id FROM (
                SELECT
                    id,
                    actor_id,
                    row_number() OVER (
                        PARTITION BY kit_id, type, value, context, source_file
                        ORDER BY (actor_id IS NULL), created_at, id
                    ) AS rn
                FROM indicators
            ) ranked
            WHERE rn > 1 AND actor_id IS NULL
        )
        """
    )


def downgrade() -> None:
    # The deleted rows were exact copies; there is nothing to restore.
    pass
