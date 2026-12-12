"""`vdr-report-chain`: the check on the kept reports' periods (`req-fedramp-20x-vdr-period-6`).

VER-RPT-PER asks that each report cover everything since the last one. For each FedRAMP ID, scheme and chained kind
(`vdt`, `avi`), this lists every place the kept `vdr_report` periods do not join end to start:

- `gap`: a report starts after every earlier report ended, so the time between was reported by nobody;
- `overlap`: a report starts before an earlier report ended, so the time between was reported twice;
- `fork`: two reports start at the same instant, so both claim to follow the same predecessor.

A clean chain returns no rows. It reads through `tap_grid.gryphon.read_scope` with the caller's `db_alias` and writes
nothing.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from tap_grid.models import Search

from ..models.vdr_report_chain import CHAINED_KINDS

INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "fedramp_id": {"type": "string", "minLength": 1},
        "scheme": {"type": "string", "minLength": 1},
    },
    "additionalProperties": False,
}


def _iso(value: Any) -> str:
    return value.isoformat()


def chain_issues(*, db_alias: str, fedramp_id: str | None = None, scheme: str | None = None) -> list[dict[str, Any]]:
    """Every gap, overlap and fork in the kept reports, in chain order."""
    from tap_grid.gryphon import read_scope

    from ..models.vdr_report import Fedramp20xVdrReport

    rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, Fedramp20xVdrReport, db_alias=db_alias).filter(kind__in=CHAINED_KINDS)
    if fedramp_id is not None:
        rel = rel.filter(fedramp_id=fedramp_id)
    if scheme is not None:
        rel = rel.filter(scheme=scheme)
    chains: dict[tuple[str, str, str], list[Any]] = defaultdict(list)
    for report in rel:
        chains[(report.fedramp_id, report.scheme, report.kind)].append(report)
    rows: list[dict[str, Any]] = []
    for (fid, sch, kind), reports in sorted(chains.items()):
        reports.sort(key=lambda r: (r.period_from, r.period_to, str(r.entity_id)))
        # `reach` is the report covering furthest so far: a later report is a gap or overlap against it, not just
        # against its neighbour, so a short report nested inside a long one cannot make a false gap.
        reach = reports[0]
        for previous, after in zip(reports, reports[1:], strict=False):
            before = reach
            if after.period_to > reach.period_to:
                reach = after
            if after.period_from == previous.period_from:
                issue, before = "fork", previous
            elif after.period_from > before.period_to:
                issue = "gap"
            elif after.period_from < before.period_to:
                issue = "overlap"
            else:
                continue
            rows.append(
                {
                    "fedramp_id": fid,
                    "scheme": sch,
                    "kind": kind,
                    "issue": issue,
                    "before_id": str(before.entity_id),
                    "before_period_to": _iso(before.period_to),
                    "after_id": str(after.entity_id),
                    "after_period_from": _iso(after.period_from),
                }
            )
    return rows


def vdr_report_chain(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """The `vdr-report-chain` runner: one row per gap, overlap or fork (`req-fedramp-20x-vdr-period-6`)."""
    unknown = sorted(set(inputs) - set(INPUT_SCHEMA["properties"]))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    rows = chain_issues(db_alias=db_alias, fedramp_id=inputs.get("fedramp_id"), scheme=inputs.get("scheme"))
    return {"nodes": [], "edges": [], "rows": rows, "info": {"row_count": len(rows)}, "warnings": {}}
