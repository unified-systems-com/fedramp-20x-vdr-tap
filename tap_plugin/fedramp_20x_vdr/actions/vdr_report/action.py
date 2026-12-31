"""`vdr_report`: the CARES action that builds, validates and keeps the three FedRAMP VDR documents.

One run, for one offering and one scheme (`req-fedramp-20x-vdr-report-action`):

1. claim the `vdt` and `avi` chain nodes in a batch of their own, then read their versions, the database time
   (`generated_at`) and each kind's period start from the kept reports (`req-fedramp-20x-vdr-period`);
2. read the exposures and what they reach (`report.grid.exposure_facts`), histories through `grid_histories`;
3. build the three documents (`report.records.build_documents`), every text screened (`report.screen`);
4. validate all three against the pinned schemas (`report.schemas.checked`); any failure fails the run and keeps
   nothing;
5. hold each document as a file through `ctx.files.hold`;
6. submit one batch: the three run-minted `vdr_report` nodes, each file's `FILE_CONTENTS` edge, and the guarded
   advance of the two chain nodes (conditional on the version read in step 1).

It reads the grid and writes to the grid and TAP's own file store; it names no secret and calls nothing outside.

Spec: specs/spec-fedramp-20x-vdr-v0.md (req-fedramp-20x-vdr-report-action, -report, -period, -mapping, -schemas).
"""

from __future__ import annotations

import io
import json
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

from tap_cares.actions import NO_SECRETS, ActionBase

from ...deadlines import CLASS_INPUTS, fedramp_class_of
from ...models.vdr_report import KINDS
from ...models.vdr_report_chain import CHAINED_KINDS

REPORT_TYPE = "fedramp_20x_vdr__vdr_report"
CHAIN_TYPE = "fedramp_20x_vdr__vdr_report_chain"
HEADS = "HEADS_VDR_REPORT__fedramp_20x_vdr"
FILE_CONTENTS = "FILE_CONTENTS"
BATCH_SOURCE = "plugins.fedramp_20x_vdr.actions.vdr_report"
_SEGMENT = "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"

CONFIG_SCHEMA: dict[str, Any] = {
    "$id": "https://tap.example/fedramp_20x_vdr/vdr_report_action.config.schema.json",
    "type": "object",
    "properties": {
        "fedramp_id": {"type": "string", "title": "FedRAMP ID", "pattern": _SEGMENT},
        "certification_package_overview_uri": {
            "type": "string", "title": "Certification package overview URI", "format": "uri", "minLength": 1,
        },
        "fedramp_class": {"type": "string", "title": "FedRAMP class", "enum": list(CLASS_INPUTS)},
        "scheme": {"type": "string", "title": "Evaluation scheme", "pattern": _SEGMENT},
        "reporting_start": {"type": "string", "title": "Reporting start", "format": "date-time", "minLength": 1},
        # req-fedramp-20x-vdr-grouping: the computing_core host groups whose duplicate records are written as one.
        # Required, with no default: an empty list says "consolidate nothing" (George, Q288).
        "consolidate_host_groups": {
            "type": "array",
            "title": "Host groups to consolidate",
            "description": "The computing_core host groups whose duplicate records are reported as one. Empty: none.",
            "uniqueItems": True,
            "items": {
                "type": "object",
                "properties": {
                    "host_group_type": {"type": "string", "title": "Host group type", "minLength": 1},
                    "stable_id": {"type": "string", "title": "Stable ID", "minLength": 1},
                },
                "required": ["host_group_type", "stable_id"],
                "additionalProperties": False,
            },
        },
    },
    "required": [
        "fedramp_id", "certification_package_overview_uri", "fedramp_class", "scheme", "reporting_start",
        "consolidate_host_groups",
    ],
    "additionalProperties": False,
}  # fmt: skip

#: The required settings that are text: each must be present and not blank. `consolidate_host_groups` is a list.
_TEXT_SETTINGS = ("fedramp_id", "certification_package_overview_uri", "fedramp_class", "scheme", "reporting_start")


def _add_consolidate_host_groups(settings: dict[str, Any]) -> dict[str, Any]:
    """Configuration schema 1 to 2: name no host group, so the configuration reports what it reported (grouping-1)."""
    return {**settings, "consolidate_host_groups": []}


class ReportRunError(RuntimeError):
    """The run cannot produce a valid report; the message names why, never a text the screen matched."""


def _settings(settings: dict[str, Any]) -> dict[str, Any]:
    """The settings, each required field present and non-empty, named when missing (req-...-report-action-2)."""
    missing = [f for f in _TEXT_SETTINGS if not str(settings.get(f) or "").strip()]
    groups = settings.get("consolidate_host_groups")
    if not isinstance(groups, list):
        # Present and a list, even when empty: absence is never read as "consolidate nothing" (Q288).
        missing.append("consolidate_host_groups")
    if missing:
        raise ReportRunError(f"the configuration is missing {', '.join(missing)}")
    for group in groups or []:
        if not isinstance(group, dict) or not all(str(group.get(k) or "").strip() for k in ("host_group_type", "stable_id")):
            raise ReportRunError("consolidate_host_groups: each entry names a host_group_type and a stable_id")
    start = datetime.fromisoformat(str(settings["reporting_start"]).replace("Z", "+00:00"))
    if start.tzinfo is None:
        raise ReportRunError("reporting_start must carry a time zone")
    # Q209c: a class given in upper case is read as lower case, so the report and its rows name it one way.
    return {**settings, "fedramp_class": fedramp_class_of(settings["fedramp_class"]), "reporting_start": start.astimezone(UTC)}


def _report_instant() -> datetime:
    """The report instant, `generated_at`: the application's clock, read after the claim (req-...-period).

    The one place a run reads its instant. It is the application's clock (`django.utils.timezone.now()`) because the
    grid's history is stamped with that clock and core's as-of listings are checked against it, so the history, the
    as-of reads and the periods of a run share one clock.
    """
    from django.utils import timezone

    return timezone.now().astimezone(UTC)


def _chains(fedramp_id: str, scheme: str, *, db_alias: str) -> dict[str, dict[str, Any]]:
    """`{kind: {entity_id, version, head}}` for the offering's chain nodes as the grid holds them now."""
    from tap_grid.gryphon import read_scope

    from ...models.vdr_report_chain import VdrReportChain

    out: dict[str, dict[str, Any]] = {}
    rows = read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrReportChain, db_alias=db_alias).filter(
        fedramp_id=fedramp_id, scheme=scheme
    )
    for row in rows:
        out[row.kind] = {"entity_id": str(row.entity_id), "version": row.entity.version, "head": None}
    if out:
        heads = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias).filter(
            edge_type=HEADS, from_entity_id__in=[c["entity_id"] for c in out.values()]
        )
        by_id = {c["entity_id"]: c for c in out.values()}
        for src, dst in heads.values_list("from_entity_id", "to_entity_id"):
            by_id[str(src)]["head"] = str(dst)
    return out


def _period_starts(fedramp_id: str, scheme: str, reporting_start: datetime, *, db_alias: str) -> dict[str, datetime]:
    """Each chained kind starts at the latest kept report's `period_to`, whichever configuration kept it, else at
    `reporting_start` (req-fedramp-20x-vdr-period-1, -2)."""
    from django.db.models import Max

    from tap_grid.gryphon import read_scope

    from ...models.vdr_report import Fedramp20xVdrReport

    rows = (
        read_scope.node_relation(read_scope.DEFAULT_SCOPE, Fedramp20xVdrReport, db_alias=db_alias)
        .filter(fedramp_id=fedramp_id, scheme=scheme, kind__in=CHAINED_KINDS)
        .values("kind")
        .annotate(last=Max("period_to"))
    )
    last = {row["kind"]: row["last"] for row in rows}
    return {kind: last.get(kind) or reporting_start for kind in CHAINED_KINDS}


def _document(what: str, nodes: list[dict[str, Any]], edges: list[dict[str, Any]],
              deletes: list[dict[str, Any]] | None = None) -> dict[str, Any]:  # fmt: skip
    from tap_grid.grift.upgrade import build_header

    name = f"fedramp_20x_vdr vdr_report: {what}"
    batch: dict[str, Any] = {
        "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": name, "dimensions": {}},
        "batch_node": {"source": BATCH_SOURCE, "name": name, "description": f"One run of the VDR report action: {what}."},
        "nodes": nodes,
        "edges": edges,
    }
    if deletes:
        batch["deletes"] = {"on_missing": "error", "on_tombstoned": "error", "edges": deletes, "nodes": []}
    document: dict[str, Any] = {"metadata": {}, "_reserved": {}, "batches": [batch]}
    document["metadata"] = build_header(document)
    return document


def _chain_node(kind: str, s: dict[str, Any], fields: dict[str, Any], chain: dict[str, Any] | None,
                *, expected: bool) -> dict[str, Any]:  # fmt: skip
    entity: dict[str, Any] = {"entity_type": CHAIN_TYPE, "name": f"{s['fedramp_id']} {s['scheme']} {kind} chain",
                              "dimensions": {}}  # fmt: skip
    if chain is None:
        entity["ref"] = f"chain-{kind}"
    else:
        entity["entity_id"] = chain["entity_id"]
        if expected:
            entity["entity_expected_version"] = chain["version"]
    return {"entity": entity, "node": {"fedramp_id": s["fedramp_id"], "scheme": s["scheme"], "kind": kind, **fields}}


def _stamp(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


class VdrReportAction(ActionBase):
    """Build, validate and keep the offering's three VDR documents for the configured scheme.

    TAP-IMPLEMENTS: req-fedramp-20x-vdr-report-action (derivation) — the action: configuration, one run, three
        kept documents behind one guarded chain advance.
    """

    ACTION_VERSION: ClassVar[int] = 1
    # Approved by George, atc2 Q28 ("go for 30 min"), from the measured runs recorded in the spec
    # (req-fedramp-20x-vdr-report-action-9, Q168e): 20,000 exposures ran in 505 s, history reads about 80% of build.
    DEADLINE: ClassVar[timedelta] = timedelta(minutes=30)
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = CONFIG_SCHEMA
    # 2: `consolidate_host_groups`, required (req-fedramp-20x-vdr-grouping; a breaking change, George Q288).
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 2
    CONFIG_MIGRATIONS: ClassVar[dict[int, Any]] = {2: _add_consolidate_host_groups}
    SECRETS: ClassVar[Any] = NO_SECRETS
    # Two runs of one configuration would race for its chain; two configurations for one offering are kept apart
    # by the chain itself (req-fedramp-20x-vdr-period-3).
    OVERLAP_WITHIN_CONFIGURATION: ClassVar[bool] = False
    OVERLAP_ACROSS_CONFIGURATIONS: ClassVar[bool] = True

    # -- self-test (req-fedramp-20x-vdr-report-action-7, -8) --------------------------------------------------------

    @classmethod
    def self_test(cls, config: Any) -> Any:
        """The run's own path, cut down: at most one record per document, validated, nothing kept."""
        from tap_cares.collectors.readiness import CollectorReadinessStatus, CollectorSelfTestResult

        checked_at = datetime.now(UTC)
        try:
            summary = cls.build(config.settings, db_alias="default", limit=1, generated_at=checked_at)[1]
        except Exception as exc:  # noqa: BLE001 - every cause is reported, by name, as not ready
            return CollectorSelfTestResult(
                status=CollectorReadinessStatus.MISCONFIGURED, summary=f"vdr_report self-test: {exc}", checked_at=checked_at
            )
        return CollectorSelfTestResult(
            status=CollectorReadinessStatus.READY, summary=f"vdr_report self-test: {summary}", checked_at=checked_at
        )

    @classmethod
    def build(
        cls,
        settings: dict[str, Any],
        *,
        db_alias: str,
        generated_at: datetime,
        limit: int | None = None,
        starts: dict[str, datetime] | None = None,
    ) -> tuple[dict[str, dict[str, Any]], str, dict[str, tuple[datetime, datetime]], list[str], list[Any]]:
        """`(documents by kind, summary, periods, warnings, removals)`, every document validated.

        Raises when a document cannot be built or does not validate. A screen match does not raise: it is cut,
        marked in the document and returned as a removal for the run report (Q19 b, Q21).
        """
        from ...methods import registered_method
        from ...report.grid import HostGroupsMissing, exposure_facts, named_host_groups, timeframes
        from ...report.records import build_documents
        from ...report.schemas import checked

        s = _settings(settings)
        try:
            tf = timeframes(s["fedramp_class"], db_alias=db_alias)
        except Exception as exc:  # noqa: BLE001 - the self-test names the mismatch (req-...-report-action-8)
            raise ReportRunError(f"fedramp_class {s['fedramp_class']!r} has no timeframe rows ({exc})") from exc
        # The named host groups, before the exposures are read: one the grid does not hold fails the run (Q287b).
        group_keys = sorted({(str(g["host_group_type"]), str(g["stable_id"])) for g in s["consolidate_host_groups"]})
        try:
            named = named_host_groups(group_keys, db_alias=db_alias)
        except HostGroupsMissing as exc:
            raise ReportRunError(str(exc)) from exc
        facts = exposure_facts(s["scheme"], generated_at, db_alias=db_alias, host_groups=named)
        if not any(f.evaluated for f in facts) and registered_method(s["scheme"]) is None:
            raise ReportRunError(f"scheme {s['scheme']!r} has no evaluations and no registered method")
        starts = starts or dict.fromkeys(CHAINED_KINDS, s["reporting_start"])
        periods = {**{k: (starts[k], generated_at) for k in CHAINED_KINDS}, "mrh": (s["reporting_start"], generated_at)}
        for kind, (start, end) in periods.items():
            if not start < end:
                raise ReportRunError(f"the {kind} period does not run forward: it starts {start} and ends {end}")
        docs = build_documents(
            facts, uri=s["certification_package_overview_uri"], periods=periods, generated_at=generated_at, tf=tf,
            scheme=s["scheme"], limit=limit, host_groups=group_keys,
        )  # fmt: skip
        by_kind = docs.by_kind()
        checked(by_kind)  # raises SchemaRejected naming the $id and pointer (req-fedramp-20x-vdr-report-action-4)
        counts = {k: _record_count(k, d) for k, d in by_kind.items()}
        summary = ", ".join(f"{k} {counts[k]} record(s)" for k in KINDS) + f" valid for scheme {s['scheme']}"
        if docs.removals:
            summary += f"; {len(docs.removals)} screened text(s) removed"
        if docs.withdrawn:
            by_reason = Counter(reason or "reason unknown" for reason in docs.withdrawn.values())
            summary += f"; {len(docs.withdrawn)} withdrawn record(s) left out (" + ", ".join(
                f"{reason} {n}" for reason, n in sorted(by_reason.items())
            ) + ")"
        if docs.finding_gone:
            # Q456: left out as a withdrawn record is, and counted by reason (req-fedramp-20x-vdr-mapping-19).
            gone_by = Counter(reason or "reason unknown" for reason in docs.finding_gone.values())
            summary += f"; {len(docs.finding_gone)} record(s) left out, the finding gone with no fix (" + ", ".join(
                f"{reason} {n}" for reason, n in sorted(gone_by.items())
            ) + ")"
        if docs.superseded:
            # Q263a: left out as a withdrawn record is, and counted. Q264e: no period is re-issued; the run says how many
            # of them the last kept historical document still called Remediated, which is none from the next run on.
            summary += f"; {len(docs.superseded)} superseded record(s) left out (replaced, not remediated)"
            earlier = None if limit is not None else _last_reported_remediated(s, db_alias=db_alias)
            if earlier is not None:
                again = len(earlier & set(docs.superseded))
                if again:
                    summary += f", {again} of them reported Remediated in the last kept historical document"
        if docs.consolidation is not None:
            # req-fedramp-20x-vdr-grouping-10: in the run summary, never in a document (Q284c).
            summary += "; consolidated by host group: " + ", ".join(
                f"{group_type}/{stable_id} {consolidated} record(s) into {written}"
                for (group_type, stable_id), (consolidated, written) in sorted(docs.consolidation.groups.items())
            )
            if docs.consolidation.several:
                summary += f"; {docs.consolidation.several} record(s) left per host (host in several named groups)"
        return by_kind, summary, periods, list(docs.warnings), list(docs.removals)

    # -- the run ------------------------------------------------------------------------------------------------------

    def act(self, ctx: Any) -> None:
        from tap_cares.run_report import Scope

        from ...report.schemas import schema_identity

        db_alias = "default"
        s = _settings(dict(self.config.settings))
        run_id = str(ctx.job_entity_id)
        scope = Scope("offering", f"{s['fedramp_id']}/{s['scheme']}")
        ctx.report.declare_scopes([scope])

        # 1. Claim, then read (req-fedramp-20x-vdr-period): every claim writes a value no other run writes.
        before = _chains(s["fedramp_id"], s["scheme"], db_alias=db_alias)
        ctx.submit_grift(
            _document(
                "claim",
                [_chain_node(k, s, {"last_claim_run_id": run_id}, before.get(k), expected=False) for k in CHAINED_KINDS],
                [],
            )
        )
        chains = _chains(s["fedramp_id"], s["scheme"], db_alias=db_alias)
        generated_at = _report_instant()
        starts = _period_starts(s["fedramp_id"], s["scheme"], s["reporting_start"], db_alias=db_alias)

        # 2-4. Read, build, validate; nothing is kept unless all three validate.
        documents, summary, periods, warnings, removals = self.build(
            s, db_alias=db_alias, generated_at=generated_at, starts=starts
        )
        for warning in warnings:
            ctx.report.warn("7a1e", "ACCEPTED_WITHOUT_RATIONALE", warning)
        # Every cut, verbatim, in TAP's run report and nowhere else (George, Q19 b; Q21 a(i), b).
        for cut in removals:
            ctx.report.warn(
                "7a1f",
                "SCREENED_TEXT_REMOVED",
                f"{cut.tracking_id} {cut.field}: removed a {cut.pattern} (VER-RPT-NID)",
                message_data={
                    "exposure": cut.tracking_id, "field": cut.field, "pattern": cut.pattern, "removed": cut.removed,
                },
            )  # fmt: skip

        # 5. Hold each document as a new file (req-fedramp-20x-vdr-report: a new file every time).
        held: dict[str, Any] = {}
        for kind in KINDS:
            body = json.dumps(documents[kind], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            path = (
                f"/fedramp_20x_vdr/{s['fedramp_id']}/{s['scheme']}/{kind}/"
                f"{s['fedramp_id']}-{kind}-{_stamp(generated_at)}-{run_id}.json"
            )
            held[kind] = ctx.files.hold(path, io.BytesIO(body), media_type="application/json",
                                        reason=f"VDR {kind} report for {s['fedramp_id']}")  # fmt: skip

        # 6. One batch: the reports, their FILE_CONTENTS, and the guarded advance of the chain.
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        deletes: list[dict[str, Any]] = []
        report_ids: dict[str, str] = {}
        for kind in KINDS:
            schema_id, schema_version = schema_identity(kind)
            start, end = periods[kind]
            report_ids[kind] = rid = str(uuid.uuid4())
            nodes.append(
                {
                    "entity": {"entity_id": rid, "entity_type": REPORT_TYPE, "dimensions": {},
                               "name": f"{s['fedramp_id']} {s['scheme']} {kind} {generated_at:%Y-%m-%dT%H:%M:%SZ}"},
                    # No `tap_run_id`: core fills it with this run's id (req-tap-cares-run-id-7).
                    "node": {
                        "kind": kind,
                        "generated_at": generated_at.isoformat(),
                        "period_from": start.isoformat(),
                        "period_to": end.isoformat(),
                        "schema_id": schema_id,
                        "schema_version": schema_version,
                        "fedramp_id": s["fedramp_id"],
                        "certification_package_overview_uri": s["certification_package_overview_uri"],
                        "fedramp_class": s["fedramp_class"],
                        "scheme": s["scheme"],
                        "reporting_start": s["reporting_start"].isoformat(),
                        "run_configuration_id": str(self.config.run_configuration_entity_id),
                        "run_configuration_version": int(self.config.run_configuration_version),
                        "record_count": _record_count(kind, documents[kind]),
                    },
                }
            )  # fmt: skip
            edges.append(_edge(str(held[kind].entity_id), rid, FILE_CONTENTS, {"sha256": held[kind].sha256}))
        for kind in CHAINED_KINDS:
            chain = chains.get(kind)
            if chain is None:
                raise ReportRunError(f"the {kind} chain node is missing after this run's claim")
            nodes.append(_chain_node(kind, s, {"last_advance_run_id": run_id}, chain, expected=True))
            if chain["head"]:
                deletes.append({"edge_type": HEADS, "from": {"entity_id": chain["entity_id"]},
                                "to": {"entity_id": chain["head"]},
                                "reason": "the chain advances to this run's report"})  # fmt: skip
            edges.append(_edge(chain["entity_id"], report_ids[kind], HEADS, {}))
        ctx.submit_grift(_document("reports", nodes, edges, deletes))

        ctx.report.scope_done(scope, "complete")
        ctx.report.set_summary(f"vdr_report {s['fedramp_id']}: {summary}.")


def _last_reported_remediated(s: dict[str, Any], *, db_alias: str) -> set[str] | None:
    """The `providerTrackingId`s the offering's latest kept `mrh` document calls Remediated, for the scheme.

    None when there is no kept `mrh`, or it cannot be read as issued (`req-fedramp-20x-vdr-report-read`): the run then
    says nothing about earlier reports, and never guesses.
    """
    from tap_grid.gryphon import read_scope

    from ...models.vdr_report import Fedramp20xVdrReport
    from ...report import summary as kept

    last = (
        read_scope.node_relation(read_scope.DEFAULT_SCOPE, Fedramp20xVdrReport, db_alias=db_alias)
        .filter(kind="mrh", fedramp_id=s["fedramp_id"], scheme=s["scheme"])
        .order_by("-generated_at")
        .values_list("entity_id", flat=True)
        .first()
    )
    if last is None:
        return None
    try:
        document = kept.load(str(last), db_alias=db_alias, kind="mrh").document
    except kept.ReportUnreadable:
        return None
    return {
        str(detail["providerTrackingId"])
        for detail in document.get("activeVulnerabilities", [])
        if detail.get("finalDisposition") == "Remediated"
    }


def _edge(src: str, dst: str, edge_type: str, properties: dict[str, Any]) -> dict[str, Any]:
    return {
        "entity": {"entity_type": "edge", "dimensions": {}, "entity_id": str(uuid.uuid4())},
        "edge": {"from_entity_id": src, "to_entity_id": dst, "edge_type": edge_type, "properties": properties},
    }


def _record_count(kind: str, document: dict[str, Any]) -> int:
    if kind == "vdt":
        return len(document["vulnerabilities"])
    if kind == "avi":
        return len(document["acceptedVulnerabilities"])
    return len(document["activeVulnerabilities"]) + len(document["acceptedVulnerabilities"])
