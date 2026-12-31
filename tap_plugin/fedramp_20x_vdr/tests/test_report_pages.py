"""The kept-report pages on a grid: the bundle, and its Searches over reports a real run kept.

Spec: specs/spec-fedramp-20x-vdr-v0.md (`req-fedramp-20x-vdr-report-read`, `-page-reports`, `-page-report-vdt`,
`-page-report-avi`, `-page-report-mrh`, `-page-report-record`). Every value is invented (CVE-2099).
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr
from tap_plugin.fedramp_20x_vdr import report_pages
from tap_plugin.fedramp_20x_vdr.report import summary
from tap_plugin.fedramp_20x_vdr.tests.grid import (
    back_with_input,
    evaluation,
    exploitability,
    exposure,
    finding,
    node,
    reachability,
)

from tap_grid.grift import grift_import
from tap_grid.models import Edge, Entity, Search
from tap_grid.services import create_edge

KEY = "fedramp_20x_vdr:vdr_report"
PACKAGE = Path(vdr.__file__).resolve().parents[1]
GRIFT = PACKAGE / "grift"
SETTINGS = {
    "fedramp_id": "FR2099000001",
    "certification_package_overview_uri": "https://example.com/package",
    "fedramp_class": "b",
    "scheme": "algo",
    "reporting_start": "2026-01-01T00:00:00Z",
    "consolidate_host_groups": [],
}
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def _bundle() -> dict[str, Any]:
    return json.loads((GRIFT / "vdr-reports-page.grift.json").read_text(encoding="utf-8"))


# -- the bundle, without a grid ---------------------------------------------------------------------------------------


@pytest.mark.spec("req-fedramp-20x-vdr-page-reports-3")
def test_the_committed_bundle_is_what_the_producer_builds() -> None:
    assert (GRIFT / "vdr-reports-page.grift.json").read_text(encoding="utf-8") == report_pages.render()


@pytest.mark.spec("req-fedramp-20x-vdr-page-reports-3")
def test_every_id_is_a_real_uuid7_and_every_key_is_used() -> None:
    ids = json.loads((GRIFT / "vdr-reports-page.ids.json").read_text(encoding="utf-8"))
    assert sorted(ids) == sorted(report_pages.keys())
    assert all(UUID.match(v) for v in ids.values()) and len(set(ids.values())) == len(ids)


@pytest.mark.spec("req-fedramp-20x-vdr-page-reports-3")
def test_slugs_and_ids_are_unique_across_every_bundle_of_the_plugin() -> None:
    """The plugin's page bundles are written by more than one change; none may reuse another's slug or id."""
    ids: dict[str, str] = {}
    slugs: dict[str, str] = {}
    for path in sorted(GRIFT.glob("*.grift.json")):
        for batch in json.loads(path.read_text(encoding="utf-8")).get("batches", []):
            items = (
                [batch["batch_entity"]]
                + [n["entity"] for n in batch.get("nodes", [])]
                + [e["entity"] for e in batch.get("edges", [])]
            )
            for entity in items:
                assert ids.setdefault(entity["entity_id"], path.name) == path.name, entity["entity_id"]
            for n in batch.get("nodes", []):
                if n["entity"]["entity_type"] in ("page", "panel"):
                    slug = f"{n['entity']['entity_type']}:{n['node']['slug']}"
                    assert slugs.setdefault(slug, path.name) == path.name, slug


@pytest.mark.spec("req-fedramp-20x-vdr-page-reports-3")
def test_every_slot_has_one_panel_edge_and_every_panel_one_search() -> None:
    [batch] = _bundle()["batches"]
    nodes = {n["entity"]["entity_id"]: n for n in batch["nodes"]}
    by_type: dict[str, list[dict[str, Any]]] = {}
    for e in batch["edges"]:
        by_type.setdefault(e["edge"]["edge_type"], []).append(e["edge"])
    for page in (n for n in batch["nodes"] if n["entity"]["entity_type"] == "page"):
        slots = [row["panel-id"] for col in page["node"]["layout"]["columns"].values() for row in col["rows"].values()]
        edges = [e for e in by_type["USES_PANEL"] if e["from_entity_id"] == page["entity"]["entity_id"]]
        assert sorted(slots) == sorted(e["properties"]["hotlink"]["value"] for e in edges)
        for e in edges:
            assert nodes[e["to_entity_id"]]["entity"]["entity_type"] == "panel"
            search = nodes[
                next(u["to_entity_id"] for u in by_type["USES_SEARCH"] if u["from_entity_id"] == e["to_entity_id"])
            ]
            declared = set(search["node"].get("input_schema", {}).get("properties", {}))
            assert (
                set(e["properties"].get("inputs", {})) <= declared
            )  # a fixed input the Search does not take is dropped
    panels = [n for n in batch["nodes"] if n["entity"]["entity_type"] == "panel"]
    assert sorted(u["from_entity_id"] for u in by_type["USES_SEARCH"]) == sorted(
        p["entity"]["entity_id"] for p in panels
    )


@pytest.mark.spec("req-fedramp-20x-vdr-page-report-vdt-1")
def test_each_kind_page_fixes_its_kind_on_every_slot() -> None:
    [batch] = _bundle()["batches"]
    pages = {
        n["node"]["slug"]: n["entity"]["entity_id"] for n in batch["nodes"] if n["entity"]["entity_type"] == "page"
    }
    for kind in ("vdt", "avi", "mrh"):
        edges = [
            e["edge"]
            for e in batch["edges"]
            if e["edge"]["from_entity_id"] == pages[f"/fedramp-20x-vdr/reports/{kind}"]
        ]
        assert edges and all(e["properties"]["inputs"]["kind"] == kind for e in edges)


@pytest.mark.spec("req-fedramp-20x-vdr-page-report-vdt-1")
def test_no_card_or_column_tones_a_rating() -> None:
    """A rating is a classification; bad is kept for a fact that needs action (agreed with the method pages)."""
    text = json.dumps(_bundle())
    assert not re.search(r'"N[0-5]": "(bad|warn|good)"', text)


# -- the Searches, over reports a run kept ----------------------------------------------------------------------------

pytestmark_db = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture
def kept(tmp_path: Path, settings: Any, method_registry: Any) -> dict[str, Any]:
    """Two runs of the report action over three rated exposures, one accepted; the pages bundle imported."""
    from tap_auth.actors import BOOTLOADER, acting_as, get_builtin_actor
    from tap_cares.models import Action
    from tap_cares.registry import reconcile_action_nodes
    from tap_cares.services import create_run_configuration, run_action
    from tap_files.store.local import LocalBackend

    for name in ("timeframes.grift.json", "vdr-reports-page.grift.json"):
        result = grift_import(json.loads((GRIFT / name).read_text(encoding="utf-8")))
        assert result.success, [e.message for e in result.errors]
    root = tmp_path / "files"
    root.mkdir()
    LocalBackend(root).initialise()
    settings.TAP_FILES_ROOT = str(root)
    method_registry.register_method(
        scheme="algo", evaluator="algo", collector=("tests", "algo"), documented_defaults=()
    )
    with acting_as(get_builtin_actor(BOOTLOADER)):
        reconcile_action_nodes()
    action = Action.objects.get(action_registry=KEY)
    for n, pain in ((1, "N5"), (2, "N2"), (3, "N3")):
        f = finding(f"k{n}", first_detected_at="2026-11-01T00:00:00+00:00")
        v = node(
            "compliance_core__compliance_vulnerability", {"vuln_id": f"CVE-2099-000{n}", "title": "<b>libexample</b>"}
        )
        create_edge(f, v, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        x = exposure(f)
        e = evaluation(x, "algo", pain=pain, evaluator="algo", evaluated_at="2026-11-29T09:00:00+00:00")
        back_with_input(e, "pain")
        reachability(x, n == 1)
        exploitability(x, True)
    config = create_run_configuration(component=KEY, name=f"vdr {uuid.uuid4().hex[:6]}", settings=SETTINGS)
    jobs = []
    for _ in range(2):
        job = run_action(action, run_configuration=config, manual_run=True, manual_run_source="test")
        job.refresh_from_db()
        assert job.conclusion == "complete", job.report
        jobs.append(job)
    reports = [{r.kind: r for r in vdr.Fedramp20xVdrReport.objects.filter(tap_run_id=j.entity_id)} for j in jobs]
    return {"first": reports[0], "second": reports[1]}


def _search(name: str) -> Search:
    return Search.objects.get(name=f"fedramp_20x_vdr — {name}")


def _rows(name: str, **inputs: Any) -> list[dict[str, Any]]:
    from tap_grid.search import execute_search

    envelope = execute_search(_search(name), inputs or None, paginate=False)
    return envelope["rows"]


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-page-reports-1")
def test_the_index_lists_one_row_per_run_newest_first_with_each_kind_beside_the_others(kept: dict[str, Any]) -> None:
    rows = _rows("kept reports")
    assert len(rows) == 2  # two runs, three reports each
    stamps = [row["generated_at"] for row in rows]
    assert stamps == sorted(stamps, reverse=True)
    for row, run in zip(rows, ("second", "first"), strict=True):
        reports = kept[run]
        assert row["run_id"] == str(reports["vdt"].tap_run_id) and row["fedramp_id"] == SETTINGS["fedramp_id"]
        for kind, report in reports.items():
            assert row[f"{kind}_id"] == str(report.entity_id) and row[f"{kind}_url"] == report_view_url(kind, report)
            assert row[f"{kind}_records"] == report.record_count and row[kind] == f"{report.record_count:,} records"


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-page-reports-1")
def test_a_run_that_kept_no_report_of_a_kind_shows_none_for_it(kept: dict[str, Any]) -> None:
    from tap_grid.services import delete_node

    assert delete_node(kept["second"]["avi"].entity_id).success
    newest = _rows("kept reports")[0]
    assert (newest["avi"], newest["avi_url"], newest["avi_id"], newest["avi_records"]) == (None, None, None, None)
    assert newest["vdt_url"] and newest["mrh_url"]
    [panel] = [n["node"] for b in _bundle()["batches"] for n in b["nodes"] if n["entity"]["entity_type"] == "panel" and n["node"]["name"] == "Kept Reports"]
    kinds = [c for c in panel["config"]["columns"] if c["field"] in ("vdt", "avi", "mrh")]
    assert [c["title"] for c in kinds] == ["VER-RPT-VDT", "VER-RPT-AVI", "VER-TFR-MRH"]
    assert all(c["formatter_params"]["href_field"] == f"{c['field']}_url" and c["empty_text"] == "none" for c in kinds)


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-page-report-vdt-1")
@pytest.mark.spec("req-fedramp-20x-vdr-page-report-avi-1")
@pytest.mark.spec("req-fedramp-20x-vdr-page-report-mrh-1")
@pytest.mark.parametrize("kind", ["vdt", "avi", "mrh"])
def test_each_kind_reads_its_kept_file_as_issued(kept: dict[str, Any], kind: str) -> None:
    report = kept["first"][kind]
    rid = str(report.entity_id)
    [header] = _rows("report header", report_id=rid, kind=kind)
    assert header["title"] == SETTINGS["fedramp_id"] and header["record_count"] == report.record_count
    assert header["state"].startswith("Kept file found") and header["download_url"].startswith("/files/")
    assert header["previous_url"] is None and header["next_url"] == report_view_url(kind, kept["second"][kind])
    cards = {row["card"]: row["n"] for row in _rows("report cards", report_id=rid, kind=kind)}
    first_card = next(iter(cards))
    assert first_card in ("Records", "Accepted records", "Active")
    sides = ("active", "accepted") if kind == "mrh" else (None,)
    total = 0
    for side in sides:
        inputs = {"report_id": rid, "kind": kind, **({"side": side} if side else {})}
        rows = _rows("report records", **inputs)
        total += len(rows)
        for row in rows:
            assert row["record_url"].startswith("/fedramp-20x-vdr/reports/record?")
            if kind == "avi" or side == "accepted":
                assert row["rationale"]
    assert total == report.record_count
    for by in ("rating", "disposition"):
        assert (
            sum(row["n"] for row in _rows("report breakdown", report_id=rid, kind=kind, by=by)) == report.record_count
        )


def report_view_url(kind: str, report: Any) -> str:
    return f"/fedramp-20x-vdr/reports/{kind}?report_id={report.entity_id}"


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-report-read-3")
def test_bad_input_is_a_stated_row_never_a_crash(kept: dict[str, Any]) -> None:
    [missing] = _rows("report header", kind="vdt")
    assert missing["title"] == "No report chosen" and missing["index_url"] == "/fedramp-20x-vdr/reports"
    [unknown] = _rows("report header", report_id=str(uuid.uuid4()), kind="vdt")
    assert unknown["title"] == "No kept VDR report has this id."
    [other] = _rows("report header", report_id=str(kept["first"]["avi"].entity_id), kind="vdt")
    assert "VER-RPT-AVI" in other["title"] and "VER-RPT-AVI" in other["state"] and other["other_url"].startswith("/fedramp-20x-vdr/reports/avi?")
    from tap_grid.exceptions import SearchExecutionError

    with pytest.raises(SearchExecutionError, match="VER-RPT-AVI"):
        _rows("report cards", report_id=str(kept["first"]["avi"].entity_id), kind="vdt")


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-report-read-2")
def test_a_schema_the_plugin_never_wrote_is_refused(kept: dict[str, Any]) -> None:
    from tap_grid.exceptions import SearchExecutionError
    from tap_grid.services import patch_node

    report = kept["first"]["vdt"]
    assert patch_node(report.entity_id, {"schema_version": "9.9.9"}).success
    [header] = _rows("report header", report_id=str(report.entity_id), kind="vdt")
    assert header["state"].startswith("Cannot be shown as issued") and "9.9.9" in header["state"]
    assert header["title"] == header["state"]  # with no State line on the page, the title carries the reason
    with pytest.raises(SearchExecutionError, match="does not read"):
        _rows("report cards", report_id=str(report.entity_id), kind="vdt")


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-report-read-1")
def test_missing_bytes_are_refused_and_the_header_never_vouches_for_them(kept: dict[str, Any], settings: Any) -> None:
    """The header reads no bytes, so it never says the document was read or validated (review round 1, PR #120)."""
    import shutil

    from tap_files.store.local import LocalBackend
    from tap_grid.exceptions import SearchExecutionError

    report = kept["first"]["vdt"]
    shutil.rmtree(Path(settings.TAP_FILES_ROOT))
    Path(settings.TAP_FILES_ROOT).mkdir()
    LocalBackend(Path(settings.TAP_FILES_ROOT)).initialise()  # an empty store: the object is gone, the store is not
    [header] = _rows("report header", report_id=str(report.entity_id), kind="vdt")
    assert header["state"].startswith("Kept file found") and "As issued" not in header["state"]
    assert "Each panel below reads the file" in header["state"]  # the reading is the panels', and they refuse
    with pytest.raises(SearchExecutionError, match="holds no bytes"):
        _rows("report cards", report_id=str(report.entity_id), kind="vdt")


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-report-read-1")
@pytest.mark.spec("req-fedramp-20x-vdr-report-read-5")
@pytest.mark.parametrize("change", ["same_length", "appended"])
def test_tampered_stored_bytes_are_refused(kept: dict[str, Any], settings: Any, change: str) -> None:
    """With no schema re-run on read (Q255 a), the digest and size check is the gate: altered bytes never parse."""
    from tap_grid.exceptions import SearchExecutionError

    report = kept["first"]["vdt"]
    [edge] = Edge.objects.filter(edge_type="FILE_CONTENTS", to_entity_id=report.entity_id)
    from tap_files.models import TapFile

    held = TapFile.objects.get(entity_id=edge.from_entity_id)
    root = Path(settings.TAP_FILES_ROOT)
    stored = [p for p in root.rglob("*") if p.is_file() and p.stat().st_size == held.size_bytes and p.suffix == ".json"]
    import hashlib

    [content] = [p for p in stored if hashlib.sha256(p.read_bytes()).hexdigest() == held.sha256]
    body = content.read_bytes()
    content.chmod(0o600)
    if change == "same_length":
        assert b"libexample" in body
        content.write_bytes(body.replace(b"libexample", b"libExample", 1))  # same size, still valid JSON
    else:
        content.write_bytes(body + b" ")
    with pytest.raises(SearchExecutionError, match="differ"):
        _rows("report cards", report_id=str(report.entity_id), kind="vdt")


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-report-read-1")
def test_a_file_digest_that_disagrees_is_refused(kept: dict[str, Any]) -> None:
    from tap_grid.exceptions import SearchExecutionError

    report = kept["first"]["vdt"]
    Edge.objects.filter(edge_type="FILE_CONTENTS", to_entity_id=report.entity_id).update(
        properties={"sha256": "0" * 64}
    )
    with pytest.raises(SearchExecutionError, match="digest"):
        _rows("report cards", report_id=str(report.entity_id), kind="vdt")


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-page-report-record-1")
def test_the_record_page_shows_one_record_and_links_back(kept: dict[str, Any]) -> None:
    report = kept["first"]["vdt"]
    rid = str(report.entity_id)
    [first] = _rows("report records", report_id=rid, kind="vdt")[:1]
    [head] = _rows("record header", report_id=rid, tracking_id=first["tracking_id"])
    assert head["report_url"] == report_view_url("vdt", report)
    facts = {
        row["field"]: row["value"] for row in _rows("record facts", report_id=rid, tracking_id=first["tracking_id"])
    }
    assert facts["Provider tracking ID"] == first["tracking_id"]
    assert "<b>libexample</b>" in facts["Description"]  # the provider's text, carried as text; the table escapes it
    assert _rows("record reductions", report_id=rid, tracking_id=first["tracking_id"]) == []


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-page-reports-2")
def test_the_chain_table_reads_the_existing_check(kept: dict[str, Any]) -> None:
    assert _rows("report chain issues") == []
    assert summary.KIND_CODES["vdt"] == "VER-RPT-VDT"
    assert Entity.objects.filter(entity_type="page").count() >= 5


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-page-report-vdt-2")
@pytest.mark.parametrize("kind", ["vdt", "avi", "mrh"])
def test_the_header_links_the_run_and_its_configuration_by_name(kept: dict[str, Any], kind: str) -> None:
    """Each is a link to core's page for the entity, shown by its name when it has one and by its id when not."""
    from tap_grid.models import Entity

    report = kept["first"][kind]
    [header] = _rows("report header", report_id=str(report.entity_id), kind=kind)
    for field, entity_id, entity_type in (
        ("run", report.tap_run_id, "action_job"),
        ("run_configuration", report.run_configuration_id, "run_configuration"),
    ):
        name = (Entity.objects.get(pk=entity_id).name or "").strip()
        shown = name if name and name != str(entity_id) else str(entity_id)
        assert header[field].startswith(shown)
        assert header[f"{field}_url"] == f"/object/{entity_type}/entity--{entity_id}/"
    assert header["run_configuration"].endswith(f"revision {report.run_configuration_version}")


@pytestmark_db
@pytest.mark.spec("req-fedramp-20x-vdr-page-report-vdt-3")
@pytest.mark.parametrize("kind", ["vdt", "avi", "mrh"])
def test_a_dedicated_table_holds_exactly_the_records_its_card_counts(kept: dict[str, Any], kind: str) -> None:
    from tap_plugin.fedramp_20x_vdr.report_pages import ONLY_TABLES

    rid = str(kept["second"][kind].entity_id)
    cards = {row["card"]: row["n"] for row in _rows("report cards", report_id=rid, kind=kind)}
    every = {
        row["tracking_id"]: row
        for side in (("active", "accepted") if kind == "mrh" else (None,))
        for row in _rows("report records", report_id=rid, kind=kind, **({"side": side} if side else {}))
    }
    for only, card in (("overdue", "Overdue"), ("not_evaluated", "Not evaluated")):
        if only not in ONLY_TABLES[kind]:
            continue
        rows = _rows("report records", report_id=rid, kind=kind, only=only)
        assert len(rows) == cards[card]
        wanted = {
            tid
            for tid, row in every.items()
            if (row["overdue"] == "overdue" if only == "overdue" else row["evaluated_at"] is None)
        }
        assert {row["tracking_id"] for row in rows} == wanted


@pytest.mark.spec("req-fedramp-20x-vdr-page-report-vdt-4")
def test_every_table_offers_all_rows_and_the_links_lead_each_report_page() -> None:
    """No table switches off the Rows selector's All entry, and the links table is the first, full-width band."""
    from tap_plugin.fedramp_20x_vdr import report_pages, vdr_pages

    for bundle in (report_pages.build(), vdr_pages.build("pages"), vdr_pages.build("exceptions")):
        for item in bundle["batches"][0]["nodes"]:
            if item["entity"]["entity_type"] == "panel":
                assert "show_all_rows" not in item["node"]["config"], item["node"]["name"]
    for page in report_pages.pages():
        if page["key"] in ("page.vdt", "page.avi", "page.mrh"):
            [(width, [first])] = page["bands"][0]
            assert width == "12fr" and first["panel"].endswith(".links")
    for panel in report_pages.panels().values():
        labels = [line.get("label") for line in panel["config"].get("lines", [])]
        assert "State" not in labels and "Run" not in labels


@pytest.mark.spec("req-fedramp-20x-vdr-page-report-vdt-5")
def test_each_card_table_has_its_own_page_and_the_links_tables_show_no_heading() -> None:
    """One page per dedicated table, holding a row of links back and that table alone; no links table shows a heading."""
    from tap_plugin.fedramp_20x_vdr.report_pages import INDEX, ONLY_TABLES
    from tap_plugin.fedramp_20x_vdr.searches import report_view

    by_key = {page["key"]: page for page in report_pages.pages()}
    panels = report_pages.panels()
    for kind, onlies in ONLY_TABLES.items():
        assert panels[f"panel.{kind}.links"]["config"]["hide_header"] is True
        assert panels[f"panel.{kind}.back"]["config"]["hide_header"] is True
        assert panels[f"panel.{kind}.cards"]["config"]["value_link_field"] == "url"
        for only in onlies:
            page = by_key[f"page.{kind}.{only}"]
            # The address the card links to is the page's own.
            assert report_view.only_url(kind, only, "r").split("?")[0] == page["slug"]
            assert page["slug"].startswith(f"{INDEX}/{kind}/") and not page["discoverable"]
            [[(_w1, [back])], [(_w2, [table])]] = page["bands"]
            assert back["panel"] == f"panel.{kind}.back" and back["inputs"] == {"kind": kind}
            assert table["panel"] == f"panel.{kind}.records.{only}" and table["inputs"] == {"kind": kind, "only": only}
    assert len([key for key in by_key if key.count(".") == 2]) == sum(len(o) for o in ONLY_TABLES.values()) == 5
