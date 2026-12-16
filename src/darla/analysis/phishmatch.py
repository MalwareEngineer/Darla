"""PhishMatch — similarity-based attribution decision support.

Given an unattributed kit, rank candidate entities (Actors, Families,
Campaigns) by how well they *would* fit as the kit's attribution, based on
a weighted composite of multiple signals:

- **TLSH distance**       → structural closeness to already-attributed kits.
- **IOC overlap**         → shared indicators weighted by type specificity
                            (a Telegram bot token is far more diagnostic
                            than a shared ``example.com`` domain).
- **YARA rule overlap**   → shared family/technique rule hits.
- **Source-URL overlap**  → same or structurally similar landing URLs.
- **Redirect-chain host** → shared intermediate/relay hosts.

The scorer does *not* mutate attribution — it produces a ranked list of
candidates with per-signal breakdowns.  Analysts consume this via the
PhishMatch UI and decide whether to link the kit (writing the signal
snapshot into the junction's ``evidence_snapshot`` column).

Design principles:

1.  **Null-transparent**: zero matches returns an empty list, not random
    low-confidence noise.  The UI tells the analyst "no close matches"
    rather than surfacing 1% suggestions.
2.  **Explainable**: every score includes the *why* — which specific
    indicators / rules / TLSH neighbours drove it.
3.  **Bounded**: a request issues a fixed number of SQL statements,
    however many kits are analyzed.  SQL returns only the indicator rows
    and YARA / redirect blobs that can match the subject's, and one pass
    over every analyzed kit's ``(id, tlsh, source_url)`` adds TLSH
    neighbours and same-domain kits.  Those kits are the candidates, and
    they are scored from those rows alone.  See
    :meth:`PhishMatchScorer._matching_signal_rows` for why that is exact.
4.  **Weight-tunable**: see ``DEFAULT_WEIGHTS`` — knobs live here so we
    can iterate on the signal without touching callers.
"""

from __future__ import annotations

import logging
import uuid
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any, Literal, Protocol
from urllib.parse import urlparse

from sqlalchemy import Text, and_, cast, func, literal_column, or_, select
from sqlalchemy.orm import Session

from darla.analysis.hasher import compute_tlsh_distance
from darla.models.actor import Actor
from darla.models.analysis_result import AnalysisResult, AnalysisType
from darla.models.associations import campaign_kits, family_kits, kit_actors
from darla.models.campaign import Campaign
from darla.models.family import Family
from darla.models.indicator import Indicator, IndicatorType
from darla.models.kit import Kit, KitStatus

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Tunable weights
# ---------------------------------------------------------------------------

# Per-IOC-type weight.  High-specificity types (telegram bot tokens, chat
# IDs, crypto wallets) anchor attribution almost by themselves; generic
# ones (domains, IPs) are suggestive but weak on their own.  Values are
# point contributions per matching indicator, capped in ``IOC_SIGNAL_CAP``.
IOC_TYPE_WEIGHTS: dict[IndicatorType, float] = {
    IndicatorType.TELEGRAM_BOT_TOKEN: 30.0,
    IndicatorType.TELEGRAM_CHAT_ID: 25.0,
    IndicatorType.TELEGRAM_HANDLE: 20.0,
    IndicatorType.SMTP_CREDENTIAL: 25.0,
    IndicatorType.CRYPTOCURRENCY_WALLET: 20.0,
    IndicatorType.C2_URL: 15.0,
    IndicatorType.EMAIL: 10.0,
    IndicatorType.PHONE_NUMBER: 8.0,
    IndicatorType.IP_ADDRESS: 6.0,
    IndicatorType.DOMAIN: 5.0,
    IndicatorType.SOURCE_URL: 8.0,
    IndicatorType.BASE64_BLOCK: 2.0,
}

DEFAULT_WEIGHTS: dict[str, float] = {
    # Signal caps — how much a single signal can contribute to the composite.
    "tlsh": 40.0,          # TLSH distance drops from 40 at dist=0 to 0 at dist=>=100.
    "ioc": 40.0,           # Cap on summed IOC contributions.
    "yara": 15.0,          # Cap on YARA rule overlap signal.
    "source_url": 10.0,    # Registered-domain match.
    "redirect_chain": 10.0,  # Shared redirect hostnames.
}

# TLSH distance beyond which two kits are considered unrelated for
# PhishMatch purposes.  Below TLSH_NEAR_THRESHOLD the kits are effectively
# near-duplicates.  Between them the score decays linearly.
TLSH_NEAR_THRESHOLD = 30
TLSH_MAX_DISTANCE = 150

# Minimum composite score for a candidate to surface in results.
# Below this the UI shows "no close matches" rather than noise.
MIN_SURFACE_SCORE = 5.0

# Top-N limit to prevent unbounded result growth per entity type.
RESULT_LIMIT_PER_TYPE = 10


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------


EntityType = Literal["actor", "family", "campaign"]


@dataclass
class SignalBreakdown:
    """Per-signal contribution to a candidate's composite score."""

    tlsh: float = 0.0
    ioc: float = 0.0
    yara: float = 0.0
    source_url: float = 0.0
    redirect_chain: float = 0.0

    # Evidence — shown verbatim to the analyst so they can audit *why*.
    tlsh_matches: list[dict[str, Any]] = field(default_factory=list)
    ioc_matches: list[dict[str, Any]] = field(default_factory=list)
    yara_matches: list[str] = field(default_factory=list)
    source_url_matches: list[str] = field(default_factory=list)
    redirect_matches: list[str] = field(default_factory=list)

    def total(self) -> float:
        return self.tlsh + self.ioc + self.yara + self.source_url + self.redirect_chain

    def as_dict(self) -> dict[str, Any]:
        return {
            "total": round(self.total(), 2),
            "tlsh": round(self.tlsh, 2),
            "ioc": round(self.ioc, 2),
            "yara": round(self.yara, 2),
            "source_url": round(self.source_url, 2),
            "redirect_chain": round(self.redirect_chain, 2),
            "evidence": {
                "tlsh": self.tlsh_matches,
                "ioc": self.ioc_matches,
                "yara": self.yara_matches,
                "source_url": self.source_url_matches,
                "redirect": self.redirect_matches,
            },
        }


@dataclass
class Candidate:
    entity_type: EntityType
    entity_id: uuid.UUID
    entity_name: str
    auto_generated: bool
    score: float
    signals: SignalBreakdown
    supporting_kit_ids: list[uuid.UUID] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "entity_id": str(self.entity_id),
            "entity_name": self.entity_name,
            "auto_generated": self.auto_generated,
            "score": round(self.score, 2),
            "signals": self.signals.as_dict(),
            "supporting_kit_ids": [str(kid) for kid in self.supporting_kit_ids],
        }


@dataclass
class PhishMatchResult:
    kit_id: uuid.UUID
    actors: list[Candidate] = field(default_factory=list)
    families: list[Candidate] = field(default_factory=list)
    campaigns: list[Candidate] = field(default_factory=list)
    # Null-result transparency.
    no_matches_reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "kit_id": str(self.kit_id),
            "actors": [c.as_dict() for c in self.actors],
            "families": [c.as_dict() for c in self.families],
            "campaigns": [c.as_dict() for c in self.campaigns],
            "no_matches_reason": self.no_matches_reason,
        }


# ---------------------------------------------------------------------------
# Scoring engine
# ---------------------------------------------------------------------------


class _KitLike(Protocol):
    """The kit columns the scorer reads: an ORM ``Kit`` or a result row."""

    id: uuid.UUID
    tlsh: str | None
    source_url: str | None


# Columns of the one pass over every analyzed kit.
_KIT_COLUMNS = (Kit.id, Kit.tlsh, Kit.source_url)

# Analysis results that carry signal material.  ``uq_kit_analysis_type``
# guarantees at most one of each per kit.
_SIGNAL_RESULTS = (AnalysisType.YARA_SCAN, AnalysisType.REDIRECT_CHAIN)

# entity type -> (model, junction entity-id column, junction kit-id column)
_ENTITY_LINKS = {
    "actor": (Actor, kit_actors.c.actor_id, kit_actors.c.kit_id),
    "family": (Family, family_kits.c.family_id, family_kits.c.kit_id),
    "campaign": (Campaign, campaign_kits.c.campaign_id, campaign_kits.c.kit_id),
}


class PhishMatchScorer:
    """Composite-scoring engine.  One instance per scoring run."""

    def __init__(self, db: Session):
        self.db = db

    # -- public ----------------------------------------------------------

    def score_kit(self, kit_id: uuid.UUID) -> PhishMatchResult:
        """Score candidate entities for ``kit_id``."""
        kit = self.db.execute(select(*_KIT_COLUMNS).where(Kit.id == kit_id)).first()
        if not kit:
            return PhishMatchResult(
                kit_id=kit_id, no_matches_reason="kit_not_found"
            )

        # Pre-compute the subject kit's signal material ONCE — it's the
        # common factor in every candidate comparison.
        subject = self._load_signals([kit])[kit.id]

        # For each candidate kit (any analyzed kit not == subject), compute
        # a per-kit score.  Then group by the entities attached to that
        # kit.  This lets us report the specific supporting kits per
        # entity candidate.  Only kits that can score above zero are
        # scored, and only from the signal rows that can match the
        # subject's (see ``_matching_signal_rows``).
        others = self.db.execute(
            select(*_KIT_COLUMNS).where(
                Kit.id != kit.id,
                Kit.status == KitStatus.ANALYZED,
            )
        ).all()
        indicators, blobs = self._matching_signal_rows([subject])
        matched = indicators.keys() | {kid for kid, _ in blobs}
        roots = {subject.source_root} if subject.source_root else set()

        per_kit_scores: dict[uuid.UUID, tuple[float, SignalBreakdown]] = {}
        for other in others:
            root = _matching_root(other.source_url, roots)
            if not (
                other.id in matched
                or root
                or _tlsh_near(subject.tlsh, other.tlsh)
            ):
                continue
            breakdown = self._score_pair(
                subject, _signals_for(other, indicators, blobs, root),
            )
            if breakdown.total() <= 0:
                continue
            per_kit_scores[other.id] = (breakdown.total(), breakdown)

        if not per_kit_scores:
            return PhishMatchResult(
                kit_id=kit_id,
                no_matches_reason="no_signal_overlap_with_any_analyzed_kit",
            )

        # Aggregate per-kit scores into per-entity candidates.  An entity's
        # composite score is the *max* of its member kits' scores (rather
        # than sum, to avoid inflating large-family candidates).  We
        # retain the top supporting kit IDs and merge their evidence.
        result = PhishMatchResult(kit_id=kit_id)
        result.actors = self._aggregate_candidates("actor", per_kit_scores)
        result.families = self._aggregate_candidates("family", per_kit_scores)
        result.campaigns = self._aggregate_candidates("campaign", per_kit_scores)

        if not (result.actors or result.families or result.campaigns):
            result.no_matches_reason = (
                "signal_overlap_found_but_no_attributed_entities"
            )

        return result

    def suggest_kits_for_entity(
        self,
        entity_type: EntityType,
        entity_id: uuid.UUID,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Reverse lookup: unattributed kits that score high against this entity.

        Returns kits that:
        1.  Have at least one "attributable" status (ANALYZED).
        2.  Are NOT already linked to ``entity_id``.
        3.  Have a composite score > MIN_SURFACE_SCORE against any member
            kit of the entity.
        """
        entity_kits = self._entity_member_kits(entity_type, entity_id)
        if not entity_kits:
            return []

        attributed_kit_ids = {k.id for k in entity_kits}
        member_signals = self._load_signals(entity_kits)
        members = [member_signals[k.id] for k in entity_kits]
        member_index = _MemberIndex(members)

        subject_pool = self.db.execute(
            select(*_KIT_COLUMNS, Kit.sha256).where(
                Kit.status == KitStatus.ANALYZED,
                ~Kit.id.in_(attributed_kit_ids),
            )
        ).all()
        indicators, blobs = self._matching_signal_rows(members)
        matched = indicators.keys() | {kid for kid, _ in blobs}

        suggestions: list[dict[str, Any]] = []
        for subject_kit in subject_pool:
            near = member_index.tlsh_near(subject_kit.tlsh)
            root = _matching_root(subject_kit.source_url, member_index.roots)
            if not (near or root or subject_kit.id in matched):
                continue
            subject = _signals_for(subject_kit, indicators, blobs, root)
            best_score = 0.0
            best_breakdown: SignalBreakdown | None = None
            best_via_kit: uuid.UUID | None = None
            # A member that shares no signal scores 0 and can never be
            # best, so only the sharing ones are scored — in member order,
            # which keeps the first-best-wins tie-break.
            sharing = member_index.sharing(subject) | near
            for i in sorted(sharing):
                breakdown = self._score_pair(subject, members[i])
                if breakdown.total() > best_score:
                    best_score = breakdown.total()
                    best_breakdown = breakdown
                    best_via_kit = members[i].kit_id
            if best_score >= MIN_SURFACE_SCORE and best_breakdown:
                suggestions.append({
                    "kit_id": str(subject_kit.id),
                    "source_url": subject_kit.source_url,
                    "sha256": subject_kit.sha256,
                    "score": round(best_score, 2),
                    "via_kit_id": str(best_via_kit) if best_via_kit else None,
                    "signals": best_breakdown.as_dict(),
                })

        suggestions.sort(key=lambda s: s["score"], reverse=True)
        return suggestions[:limit]

    # -- internals -------------------------------------------------------

    @dataclass
    class _KitSignals:
        """Cached signal material for a single kit (subject or candidate)."""

        kit_id: uuid.UUID
        tlsh: str | None
        # Indicator rows (or ORM objects): anything with ``id``, ``type``
        # and ``value``.
        indicators: list[Any]
        yara_rules: set[str]
        source_root: str | None
        redirect_hosts: set[str]

        @cached_property
        def indicator_index(self) -> dict[tuple[IndicatorType, str], list[Any]]:
            """``indicators`` keyed by ``(type, lower(value))``, built once."""
            return _index_indicators(self.indicators)

    def _load_signals(
        self, kits: Sequence[_KitLike],
    ) -> dict[uuid.UUID, _KitSignals]:
        """Signal material for ``kits`` in two queries, however many kits."""
        if not kits:
            return {}
        ids = [k.id for k in kits]

        indicators: dict[uuid.UUID, list[Any]] = defaultdict(list)
        for row in self.db.execute(
            select(Indicator.kit_id, Indicator.id, Indicator.type, Indicator.value)
            .where(Indicator.kit_id.in_(ids))
            .order_by(*self._row_order(Indicator.__table__.name))
        ):
            indicators[row.kit_id].append(row)

        blobs: dict[tuple[uuid.UUID, AnalysisType], Any] = {}
        for row in self.db.execute(
            select(
                AnalysisResult.kit_id,
                AnalysisResult.analysis_type,
                AnalysisResult.result_data,
            ).where(
                AnalysisResult.kit_id.in_(ids),
                AnalysisResult.analysis_type.in_(_SIGNAL_RESULTS),
            )
        ):
            blobs.setdefault((row.kit_id, row.analysis_type), row.result_data)

        return {
            k.id: _signals_for(k, indicators, blobs, _registered_domain(k.source_url))
            for k in kits
        }

    def _row_order(self, table_name: str) -> list[Any]:
        """ORDER BY for a table's physical row order, where the dialect has one.

        A kit can hold several indicators with the same ``(type,
        lower(value))`` key (IOC dedup is case-sensitive).  Which one is
        reported as ``subject_indicator_id`` / ``peer_indicator_id``, and
        the order of IOC evidence, follow the order a kit's rows arrive
        in.  The old per-kit ``WHERE kit_id = ?`` query got them in
        physical order (index scan on ``kit_id``); a bulk query's plan
        doesn't promise that (SQLite may walk ``(type, value)`` instead),
        so it is asked for explicitly: ``ctid`` on Postgres, ``rowid`` on
        SQLite.
        """
        column = {"postgresql": "ctid", "sqlite": "rowid"}.get(
            self.db.get_bind().dialect.name,
        )
        return [literal_column(f"{table_name}.{column}")] if column else []

    def _matching_signal_rows(
        self, anchors: Iterable[_KitSignals],
    ) -> tuple[dict[uuid.UUID, list[Any]], dict[tuple[uuid.UUID, AnalysisType], Any]]:
        """Signal rows, from any kit, that can match a signal of ``anchors``.

        Two statements, however many kits:

        - Indicator rows with an anchor's ``type`` and ``lower(value)`` —
          the key ``_index_indicators`` builds.
        - YARA_SCAN blobs that mention one of the anchors' rule names, and
          REDIRECT_CHAIN blobs that mention one of their hosts (substring
          of the blob cast to text, case-insensitive for hosts, which
          Python lower-cases).  A rule name or hostname Python extracts
          from a blob appears verbatim in its JSON text.

        Returns ``(indicators by kit, blobs by (kit, type))`` in the shape
        ``_signals_for`` takes.  A candidate built from these rows scores
        exactly as one built from all of its rows: every signal compares a
        candidate against an anchor, so a row that matches no anchor
        contributes nothing, and a candidate's rows for one key keep their
        relative order (``peer_indicator_id`` is still the first of them).
        The kits these rows belong to, plus TLSH neighbours and same-domain
        kits found in Python, are the candidate set.

        Where the SQL could miss a row Python would match (accepted):

        - Indicator values whose lower-casing differs between Python's
          ``str.lower()`` and the database's ``lower()``.  ASCII is
          identical; only non-ASCII case mappings that depend on the
          database collation (e.g. a word-final Greek capital sigma,
          which Python maps to ``ς`` and Postgres to ``σ``) can differ.
        - Redirect hosts containing characters JSON escapes (``"``, ``\\``,
          control characters) or non-ASCII letters whose case mapping
          differs as above.  Neither occurs in a valid hostname.
        """
        keys_by_type: dict[IndicatorType, set[str]] = defaultdict(set)
        rules: set[str] = set()
        hosts: set[str] = set()
        for anchor in anchors:
            for ind_type, value in anchor.indicator_index:
                keys_by_type[ind_type].add(value)
            rules |= anchor.yara_rules
            hosts |= anchor.redirect_hosts

        indicators: dict[uuid.UUID, list[Any]] = defaultdict(list)
        if keys_by_type:
            for row in self.db.execute(
                select(Indicator.kit_id, Indicator.id, Indicator.type, Indicator.value)
                .where(or_(*(
                    and_(
                        Indicator.type == ind_type,
                        func.lower(Indicator.value).in_(sorted(values)),
                    )
                    for ind_type, values in keys_by_type.items()
                )))
                .order_by(*self._row_order(Indicator.__table__.name))
            ):
                indicators[row.kit_id].append(row)

        blob = cast(AnalysisResult.result_data, Text)
        mentions = []
        if rules:
            mentions.append(and_(
                AnalysisResult.analysis_type == AnalysisType.YARA_SCAN,
                or_(*(
                    blob.contains(str(rule), autoescape=True)
                    for rule in sorted(rules, key=str)
                )),
            ))
        if hosts:
            mentions.append(and_(
                AnalysisResult.analysis_type == AnalysisType.REDIRECT_CHAIN,
                or_(*(
                    blob.icontains(host, autoescape=True) for host in sorted(hosts)
                )),
            ))
        blobs: dict[tuple[uuid.UUID, AnalysisType], Any] = {}
        if mentions:
            for row in self.db.execute(
                select(
                    AnalysisResult.kit_id,
                    AnalysisResult.analysis_type,
                    AnalysisResult.result_data,
                ).where(or_(*mentions))
            ):
                blobs.setdefault((row.kit_id, row.analysis_type), row.result_data)

        return indicators, blobs

    def _score_pair(
        self, subject: _KitSignals, other: _KitSignals
    ) -> SignalBreakdown:
        """Score the subject kit against a single candidate kit."""
        breakdown = SignalBreakdown()

        # --- TLSH -------------------------------------------------------
        if subject.tlsh and other.tlsh:
            distance = compute_tlsh_distance(subject.tlsh, other.tlsh)
            tlsh_score = _tlsh_points(distance)
            if tlsh_score > 0:
                breakdown.tlsh = tlsh_score
                breakdown.tlsh_matches.append({
                    "kit_id": str(other.kit_id),
                    "distance": distance,
                    "tlsh": other.tlsh,
                })

        # --- IOC overlap ------------------------------------------------
        subject_index = subject.indicator_index
        other_index = other.indicator_index
        ioc_total = 0.0
        for key, sub_indicators in subject_index.items():
            if key not in other_index:
                continue
            ind_type, value = key
            weight = IOC_TYPE_WEIGHTS.get(ind_type, 3.0)
            ioc_total += weight
            breakdown.ioc_matches.append({
                "type": ind_type.value,
                "value": value,
                "weight": weight,
                "subject_indicator_id": str(sub_indicators[0].id),
                "peer_indicator_id": str(other_index[key][0].id),
                "peer_kit_id": str(other.kit_id),
            })
        breakdown.ioc = min(ioc_total, DEFAULT_WEIGHTS["ioc"])

        # --- YARA rule overlap -----------------------------------------
        shared_rules = subject.yara_rules & other.yara_rules
        if shared_rules:
            # Diminishing returns: first rule is 60% of cap, every additional
            # rule adds (remaining/2).  Even a single shared rule is a
            # strong signal.
            cap = DEFAULT_WEIGHTS["yara"]
            yara_score = cap * 0.6
            remaining = cap - yara_score
            for _ in range(len(shared_rules) - 1):
                yara_score += remaining / 2
                remaining /= 2
            breakdown.yara = min(yara_score, cap)
            breakdown.yara_matches = sorted(shared_rules)

        # --- source URL registered-domain match -------------------------
        if (
            subject.source_root
            and other.source_root
            and subject.source_root == other.source_root
        ):
            breakdown.source_url = DEFAULT_WEIGHTS["source_url"]
            breakdown.source_url_matches.append(subject.source_root)

        # --- redirect-chain host overlap --------------------------------
        shared_hosts = subject.redirect_hosts & other.redirect_hosts
        if shared_hosts:
            # Scale linearly up to the cap with 2+ shared hosts saturating.
            ratio = min(1.0, len(shared_hosts) / 2.0)
            breakdown.redirect_chain = DEFAULT_WEIGHTS["redirect_chain"] * ratio
            breakdown.redirect_matches = sorted(shared_hosts)

        return breakdown

    def _aggregate_candidates(
        self,
        entity_type: EntityType,
        per_kit_scores: dict[uuid.UUID, tuple[float, SignalBreakdown]],
    ) -> list[Candidate]:
        """Walk each attributed entity and aggregate its member kits' scores.

        Two queries per entity type: the junction rows (member kits per
        entity, in junction row order) and the entities themselves.
        """
        model, entity_col, kit_col = _ENTITY_LINKS[entity_type]
        members_of: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
        for entity_id, member_kit_id in self.db.execute(select(entity_col, kit_col)):
            if member_kit_id in per_kit_scores:
                members_of[entity_id].append(member_kit_id)
        if not members_of:
            return []

        has_auto = hasattr(model, "auto_generated")
        columns = [model.id, model.name]
        if has_auto:
            columns.append(model.auto_generated)

        candidates: list[Candidate] = []
        for entity in self.db.execute(select(*columns)):
            member_kits = members_of.get(entity.id)
            if not member_kits:
                continue

            # Take the MAX score across members, then merge evidence.
            best_score = 0.0
            merged = SignalBreakdown()
            for member_kit_id in member_kits:
                score, bd = per_kit_scores[member_kit_id]
                if score > best_score:
                    best_score = score
                # Merge evidence — take max per signal so the UI shows
                # the strongest supporting kit per channel.
                merged.tlsh = max(merged.tlsh, bd.tlsh)
                merged.ioc = max(merged.ioc, bd.ioc)
                merged.yara = max(merged.yara, bd.yara)
                merged.source_url = max(merged.source_url, bd.source_url)
                merged.redirect_chain = max(
                    merged.redirect_chain, bd.redirect_chain
                )
                merged.tlsh_matches.extend(bd.tlsh_matches)
                merged.ioc_matches.extend(bd.ioc_matches)
                merged.yara_matches.extend(bd.yara_matches)
                merged.source_url_matches.extend(bd.source_url_matches)
                merged.redirect_matches.extend(bd.redirect_matches)

            # Deduplicate merged evidence — multiple member kits may share
            # the same rule/domain.
            merged.yara_matches = sorted(set(merged.yara_matches))
            merged.source_url_matches = sorted(set(merged.source_url_matches))
            merged.redirect_matches = sorted(set(merged.redirect_matches))

            if best_score < MIN_SURFACE_SCORE:
                continue

            candidates.append(Candidate(
                entity_type=entity_type,
                entity_id=entity.id,
                entity_name=entity.name,
                auto_generated=bool(entity.auto_generated) if has_auto else False,
                score=best_score,
                signals=merged,
                supporting_kit_ids=member_kits[:10],
            ))

        candidates.sort(key=lambda c: c.score, reverse=True)
        return candidates[:RESULT_LIMIT_PER_TYPE]

    def _entity_member_kits(
        self, entity_type: EntityType, entity_id: uuid.UUID
    ) -> list[Kit]:
        model_map: dict[str, type] = {
            "actor": Actor, "family": Family, "campaign": Campaign,
        }
        model = model_map.get(entity_type)
        if not model:
            return []
        entity = self.db.query(model).filter(model.id == entity_id).first()
        if not entity:
            return []
        return [k for k in entity.kits if k.status == KitStatus.ANALYZED]


class _MemberIndex:
    """Which members of an entity carry each signal (for the reverse lookup).

    ``sharing`` returns the members a kit shares an indicator, YARA rule,
    redirect host or registered domain with; ``tlsh_near`` the members
    within scoring distance.  Together they are exactly the members a kit
    can score above zero against.
    """

    def __init__(self, members: Sequence[PhishMatchScorer._KitSignals]):
        self.hashes = [(i, m.tlsh) for i, m in enumerate(members) if m.tlsh]
        self.roots: dict[str, set[int]] = {}
        self._by_key: dict[tuple[IndicatorType, str], set[int]] = {}
        self._by_rule: dict[str, set[int]] = {}
        self._by_host: dict[str, set[int]] = {}
        for i, m in enumerate(members):
            if m.source_root:
                self.roots.setdefault(m.source_root, set()).add(i)
            for key in m.indicator_index:
                self._by_key.setdefault(key, set()).add(i)
            for rule in m.yara_rules:
                self._by_rule.setdefault(rule, set()).add(i)
            for host in m.redirect_hosts:
                self._by_host.setdefault(host, set()).add(i)

    def tlsh_near(self, subject_tlsh: str | None) -> set[int]:
        if not subject_tlsh:
            return set()
        return {i for i, h in self.hashes if _tlsh_near(subject_tlsh, h)}

    def sharing(self, subject: PhishMatchScorer._KitSignals) -> set[int]:
        out: set[int] = set()
        for key in subject.indicator_index:
            out |= self._by_key.get(key, set())
        for rule in subject.yara_rules:
            out |= self._by_rule.get(rule, set())
        for host in subject.redirect_hosts:
            out |= self._by_host.get(host, set())
        if subject.source_root:
            out |= self.roots.get(subject.source_root, set())
        return out


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _url_host(url: str) -> str | None:
    try:
        return (urlparse(url).hostname or "").lower() or None
    except Exception:
        return None


def _tlsh_points(distance: int | None) -> float:
    """TLSH contribution for a distance: full up to ``TLSH_NEAR_THRESHOLD``,
    then linear decay to zero at ``TLSH_MAX_DISTANCE``."""
    if distance is None or distance > TLSH_MAX_DISTANCE:
        return 0.0
    if distance <= TLSH_NEAR_THRESHOLD:
        return DEFAULT_WEIGHTS["tlsh"]
    span = TLSH_MAX_DISTANCE - TLSH_NEAR_THRESHOLD
    fraction = 1.0 - ((distance - TLSH_NEAR_THRESHOLD) / span)
    return DEFAULT_WEIGHTS["tlsh"] * max(0.0, fraction)


def _tlsh_near(subject_tlsh: str | None, other_tlsh: str | None) -> bool:
    """True when the pair would get a non-zero TLSH score."""
    if not (subject_tlsh and other_tlsh):
        return False
    return _tlsh_points(compute_tlsh_distance(subject_tlsh, other_tlsh)) > 0


def _matching_root(url: str | None, roots: Iterable[str] | dict[str, Any]) -> str | None:
    """``_registered_domain(url)`` if it is one of ``roots``, else ``None``.

    Parsing every analyzed kit's URL costs ~2 us each.  With one root (the
    ``score_kit`` case) a substring test rules out almost every URL first:
    the lower-cased host, and so its registered domain, is a substring of
    the lower-cased URL — unless the URL contains a tab or newline, which
    ``urlsplit`` deletes before parsing, so those always get the full parse.
    A candidate's domain only matters when it equals an anchor's, so
    ``None`` stands in for every other domain.
    """
    if not roots or not url:
        return None
    if len(roots) == 1:
        (root,) = roots
        lowered = url.lower()
        if (
            root not in lowered
            and "\t" not in lowered
            and "\r" not in lowered
            and "\n" not in lowered
        ):
            return None
    domain = _registered_domain(url)
    return domain if domain in roots else None


def _signals_for(
    kit: _KitLike,
    indicators: dict[uuid.UUID, list[Any]],
    blobs: dict[tuple[uuid.UUID, AnalysisType], Any],
    source_root: str | None,
) -> PhishMatchScorer._KitSignals:
    """Assemble one kit's signals from bulk-loaded rows."""
    return PhishMatchScorer._KitSignals(
        kit_id=kit.id,
        tlsh=kit.tlsh,
        indicators=indicators.get(kit.id, []),
        yara_rules=_yara_rules(blobs.get((kit.id, AnalysisType.YARA_SCAN))),
        source_root=source_root,
        redirect_hosts=_redirect_hosts(blobs.get((kit.id, AnalysisType.REDIRECT_CHAIN))),
    )


def _yara_rules(result_data: Any) -> set[str]:
    """Rule names from a YARA_SCAN ``result_data`` blob (``None`` if absent)."""
    if not isinstance(result_data, dict):
        return set()
    matches = result_data.get("matches") or []
    return {
        m.get("rule")
        for m in matches
        if isinstance(m, dict) and m.get("rule")
    }


def _redirect_hosts(result_data: Any) -> set[str]:
    """Hostnames from a REDIRECT_CHAIN ``result_data`` blob (``None`` if absent)."""
    if not isinstance(result_data, dict):
        return set()
    hosts: set[str] = set()
    for hop in result_data.get("hops") or []:
        if not isinstance(hop, dict):
            continue
        for key in ("url", "location"):
            url = hop.get(key)
            if url:
                host = _url_host(url)
                if host:
                    hosts.add(host)
    final = result_data.get("final_url")
    if final:
        host = _url_host(final)
        if host:
            hosts.add(host)
    return hosts


def _registered_domain(url: str | None) -> str | None:
    """Naive registered-domain extractor — the right-most two labels.

    We deliberately don't pull in tldextract here; for scoring purposes
    ``foo.bar.attacker.tld`` vs ``baz.attacker.tld`` both normalize to
    ``attacker.tld`` which is what matters.  Public-suffix edge cases
    (``co.uk``) will collide on ``co.uk`` — acceptable noise.
    """
    host = _url_host(url) if url else None
    if not host:
        return None
    parts = host.split(".")
    if len(parts) < 2:
        return host
    return ".".join(parts[-2:])


def _index_indicators(
    indicators: Iterable[Indicator],
) -> dict[tuple[IndicatorType, str], list[Indicator]]:
    """Group indicators by (type, normalized_value) for O(1) overlap lookup."""
    out: dict[tuple[IndicatorType, str], list[Indicator]] = defaultdict(list)
    for ind in indicators:
        key = (ind.type, (ind.value or "").lower())
        out[key].append(ind)
    return out
