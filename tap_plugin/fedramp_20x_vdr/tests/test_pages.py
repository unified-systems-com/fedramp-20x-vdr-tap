"""The Severity By Age and Most Open Findings pages: their four runners and the bundle that mounts them
(`req-fedramp-20x-vdr-page-severity-age`, `-page-open-findings`, `-page-view-mode`, `-page-exception-acceptance`).

Each test builds a small real graph through the service layer: findings detected some time before NOW, one exposure
each, a method-backed PAIN, the two analysis records, a component, and where a test needs one an exception that
covers the finding under compliance_core's rule.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.computing_core.package_identity import NO_DISTRO
from tap_plugin.fedramp_20x_vdr.exposures import AFFECTS_EDGE
from tap_plugin.fedramp_20x_vdr.searches import pages
from tap_plugin.fedramp_20x_vdr.tests.grid import (
    EXPOSES,
    back_with_input,
    evaluation,
    exploitability,
    exposure,
    finding,
    node,
    reachability,
)

from tap_grid.grift import grift_import
from tap_grid.models import Entity, Search
from tap_grid.search import execute_search
from tap_grid.services import create_edge

PACKAGE = Path(pages.__file__).parents[1]
BUNDLE = PACKAGE / "grift" / "vdr-pages.grift.json"
EXCEPTIONS_BUNDLE = PACKAGE / "grift" / "vdr-exceptions-page.grift.json"
KEY = "tap_plugin.fedramp_20x_vdr.searches.pages"
#: An hour from now: the report's exception test ignores coverage written after the instant it reads at, and these
#: tests write theirs as they run.
NOW = datetime.now(UTC).replace(microsecond=0) + timedelta(hours=1)
METHOD = {"evaluator": "algo", "evaluated_at": "2026-10-20T09:00:00+00:00"}
SCHEME = "algo"
CC = "compliance_core__compliance_"
CHOSEN = {"scheme": SCHEME, "fedramp_class": "d", "now": NOW.isoformat()}

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture(autouse=True)
def seeded(method_registry: Any) -> None:
    """The timeframe rows, and both schemes registered as methods so a PAIN they set is method-backed."""
    assert grift_import(json.loads((PACKAGE / "grift" / "timeframes.grift.json").read_text(encoding="utf-8"))).success
    for scheme in (SCHEME, "other"):
        method_registry.register_method(scheme=scheme, evaluator=scheme, collector=("tests", scheme), documented_defaults=())


def package(name: str) -> Entity:
    return node("computing_core__package", {"ecosystem": "pypi", "distro": NO_DISTRO, "name": name, "version": "1.0"})


def make(
    key: str,
    *,
    days: float | None = 1,
    pain: str | None = "N3",
    reachable: bool | None = None,
    exploitable: bool | None = None,
    component: Entity | None = None,
    owner_kind: str = "none",
    scheme: str = SCHEME,
) -> tuple[Entity, Entity]:
    """A finding detected ``days`` before NOW and one open exposure of it; ``pain`` is method-backed when given."""
    fields: dict[str, Any] = {}
    if days is not None:
        fields["first_detected_at"] = (NOW - timedelta(days=days)).isoformat()
    found = finding(key, **fields)
    x = exposure(found, owner_kind=owner_kind, owner_ref=f"owner-{key}" if owner_kind != "none" else "")
    if component is not None:
        create_edge(x, component, AFFECTS_EDGE)
    if reachable is not None:
        reachability(x, reachable)
    if exploitable is not None:
        exploitability(x, exploitable)
    who = {**METHOD, "evaluator": scheme}
    if pain is not None:
        back_with_input(evaluation(x, scheme, pain=pain, **who), "pain")
    else:
        evaluation(x, scheme, **who)
    return found, x


def cover(found: Entity, key: str, *, kind: str = "accepted-risk", outcome: str | None = "held", verified_hours_ago: float = 1, **exception: Any) -> Entity:
    """An exception whose one instance covers the finding under compliance_core's rule, unless an argument breaks it."""
    iso = lambda delta: (NOW + delta).isoformat()  # noqa: E731
    exc = node(
        CC + "exception",
        {
            "source": "t",
            "source_key": key,
            "name": key,
            "kind": kind,
            "status": "active",
            "granted_at": iso(timedelta(days=-30)),
            "expires_at": iso(timedelta(days=90)),
            "verify_within_hours": 24,
            **exception,
        },
    )
    instance: dict[str, Any] = {"source": "t", "source_key": f"{key}/i", "name": f"{key} instance", "anchor_count": 1}
    if outcome is not None:
        instance.update(outcome=outcome, verified_at=iso(timedelta(hours=-verified_hours_ago)))
    inst = node(CC + "exception_instance", instance)
    vuln = node(CC + "vulnerability", {"vuln_id": f"CVE-{key}", "title": "t"})
    anchor = node(CC + "artifact", {"name": f"a-{key}", "kind": "iiw", "source": "t", "source_key": f"a-{key}"})
    create_edge(exc, inst, "GRANTS_COMPLIANCE_EXCEPTION_INSTANCE__compliance_core")
    create_edge(inst, vuln, "EXEMPTS_COMPLIANCE_VULNERABILITY__compliance_core")
    create_edge(inst, anchor, "SCOPED_TO_COMPLIANCE_EXCEPTION_TARGET__compliance_core")
    create_edge(inst, found, "COVERS_COMPLIANCE_FINDING__compliance_core")
    create_edge(found, vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
    return exc


def ages(view: str = "chart", **inputs: Any) -> list[dict[str, Any]]:
    return pages.vdr_exposure_ages(Search(), {**CHOSEN, "view": view, **inputs}, db_alias="default")["rows"]


def points(**inputs: Any) -> dict[str, dict[str, Any]]:
    return {r["exposure"].split("|")[1] if "|" in r["exposure"] else r["exposure"]: r for r in ages(**inputs) if r["kind"] == "point"}


def by_key(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {r["key"]: r for r in rows}


def components(view: str = "chart", **inputs: Any) -> list[dict[str, Any]]:
    given = {k: v for k, v in CHOSEN.items() if k != "fedramp_class"}  # Most Open Findings takes no class
    return pages.vdr_open_by_component(Search(), {**given, "view": view, **inputs}, db_alias="default")["rows"]


def mode(**inputs: Any) -> dict[str, Any]:
    (row,) = pages.vdr_view_mode(Search(), {"page": pages.SEVERITY_PAGE, **inputs}, db_alias="default")["rows"]
    return row


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.hrefs += [value for name, value in attrs if tag == "a" and name == "href" and value]


def every_link(html: str) -> list[dict[str, str]]:
    parser = _Links()
    parser.feed(html)
    return [{"path": urlsplit(h).path, **{k: v[0] for k, v in parse_qs(urlsplit(h).query).items()}} for h in parser.hrefs]


def links(html: str, page: str = pages.SEVERITY_PAGE) -> list[dict[str, str]]:
    """The links that stay on the page: its choices. The links to the other VDR pages are `every_link` minus these."""
    return [link for link in every_link(html) if link["path"] == page]


class TestSelectors:
    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-1")
    def test_the_four_runners_are_registered_from_the_manifest(self) -> None:
        from tap_grid.registry import get_search_runner

        for key, runner in {
            "vdr-exposure-ages": pages.vdr_exposure_ages,
            "vdr-open-by-component": pages.vdr_open_by_component,
            "vdr-view-mode": pages.vdr_view_mode,
            "vdr-exception-acceptance": pages.vdr_exception_acceptance,
        }.items():
            assert get_search_runner(f"{KEY}:{key}") is runner

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-2")
    @pytest.mark.parametrize("absent", [{}, {"fedramp_class": ""}])
    def test_with_no_class_severity_by_age_draws_nothing(self, absent: dict[str, str]) -> None:
        make("a", component=package("openssl"))
        assert pages.vdr_exposure_ages(Search(), {"scheme": "algo", **absent}, db_alias="default")["rows"] == []

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-2")
    @pytest.mark.parametrize("absent", [{}, {"scheme": ""}])
    def test_with_no_scheme_given_the_first_by_name_is_read(self, absent: dict[str, str]) -> None:
        make("a", component=package("openssl"))
        make("b", scheme="zeta", component=package("zlib"))
        fixed = {"fedramp_class": "c", "view": "summary", "now": NOW.isoformat()}
        ages = pages.vdr_exposure_ages(Search(), {**fixed, **absent}, db_alias="default")["rows"]
        assert ages == pages.vdr_exposure_ages(Search(), {**fixed, "scheme": "algo"}, db_alias="default")["rows"]
        assert ages != pages.vdr_exposure_ages(Search(), {**fixed, "scheme": "zeta"}, db_alias="default")["rows"]
        components = pages.vdr_open_by_component(Search(), dict(absent), db_alias="default")["rows"]
        # Under algo, the first by name, the exposure zeta rated is the one not rated.
        assert {row["component"]: row["not_rated"] for row in components} == {"openssl 1.0": 0, "zlib 1.0": 1}
        assert components == pages.vdr_open_by_component(Search(), {"scheme": "algo"}, db_alias="default")["rows"]

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-2")
    def test_a_grid_with_no_scheme_draws_nothing(self) -> None:
        assert pages.vdr_exposure_ages(Search(), {"fedramp_class": "c"}, db_alias="default")["rows"] == []
        assert pages.vdr_open_by_component(Search(), {}, db_alias="default")["rows"] == []

    @pytest.mark.spec("req-fedramp-20x-vdr-page-open-findings-1")
    def test_most_open_findings_takes_no_class(self) -> None:
        with pytest.raises(ValueError, match="unknown input fedramp_class"):
            pages.vdr_open_by_component(Search(), {"scheme": "algo", "fedramp_class": "c"}, db_alias="default")

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-6")
    def test_every_row_is_returned_unless_a_limit_is_given(self) -> None:
        for n in range(3):
            make(f"e{n}", component=package(f"pkg{n}"))
        assert len(pages.vdr_open_by_component(Search(), {}, db_alias="default")["rows"]) == 3
        capped = pages.vdr_open_by_component(Search(), {"max_results": 2}, db_alias="default")
        assert len(capped["rows"]) == 2 and "1 of 3 rows were left out" in capped["warnings"]["rows_omitted"][0]
        assert len(pages.vdr_open_by_component(Search(), {"max_results": 100_000}, db_alias="default")["rows"]) == 3

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-2")
    @pytest.mark.parametrize(
        ("inputs", "message"),
        [
            ({"fedramp_class": "e"}, "fedramp_class must be one of"),
            ({"deviations": "maybe"}, "deviations must be one of"),
            ({"view": "all"}, "view must be one of"),
            ({"max_results": 0}, "max_results"),
            ({"entity_id": "x"}, "unknown input entity_id"),
        ],
    )
    def test_a_bad_input_is_refused_by_name(self, inputs: dict[str, Any], message: str) -> None:
        with pytest.raises(ValueError, match=message):
            pages.vdr_exposure_ages(Search(), {**CHOSEN, **inputs}, db_alias="default")

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-3")
    def test_the_mode_row_states_what_is_missing_and_offers_every_choice(self) -> None:
        make("a")
        make("b", scheme="other")
        row = mode()
        assert (row["scheme"], row["scheme_defaulted"], row["fedramp_class"], row["deviations"], row["schemes"]) == ("algo", True, None, "show", ["algo", "other"])
        assert "Choose a FedRAMP class to see this page." in row["html"] and "scheme to see" not in row["html"]
        assert '<strong class="tap-html-badge">algo</strong>' in row["html"]  # the scheme in force is shown, not linked
        offered = links(row["html"])
        assert {link["path"] for link in every_link(row["html"])} == set(pages.PAGES)
        assert [link["scheme"] for link in offered if "fedramp_class" not in link and link["deviations"] == "show"] == ["other"]
        assert sorted(link["fedramp_class"] for link in offered if "fedramp_class" in link and link["deviations"] == "show") == ["a", "b", "c", "d"]
        assert {link["scheme"] for link in offered if "fedramp_class" in link} == {"algo"}  # a choice keeps the scheme in force

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-3")
    def test_a_choice_keeps_the_other_choices_and_the_current_one_is_not_a_link(self) -> None:
        make("a")
        make("b", scheme="other")
        row = mode(scheme="algo", fedramp_class="C", deviations="hide")
        assert (row["fedramp_class"], row["deviations"]) == ("c", "hide")
        assert "Choose" not in row["html"]
        assert "Hiding exposures covered by an active, unexpired exception whose last check held." in row["html"]
        offered = links(row["html"])
        assert {"path": pages.SEVERITY_PAGE, "scheme": "other", "fedramp_class": "c", "deviations": "hide"} in offered
        assert {"path": pages.SEVERITY_PAGE, "scheme": "algo", "fedramp_class": "a", "deviations": "hide"} in offered
        assert {"path": pages.SEVERITY_PAGE, "scheme": "algo", "fedramp_class": "c", "deviations": "show"} in offered
        assert not [link for link in offered if link.get("scheme") == "algo" and link.get("fedramp_class") == "c" and link["deviations"] == "hide"]
        assert '<strong class="tap-html-badge">algo</strong>' in row["html"] and '<strong class="tap-html-badge">C</strong>' in row["html"]

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-5")
    def test_each_page_links_to_the_other_two_and_carries_only_what_the_target_reads(self) -> None:
        make("a")
        row = mode(scheme="algo", fedramp_class="c", deviations="hide")
        away = [link for link in every_link(row["html"]) if link["path"] != pages.SEVERITY_PAGE]
        assert {"path": pages.FINDINGS_PAGE, "scheme": "algo", "deviations": "hide"} in away
        assert {"path": pages.EXCEPTIONS_PAGE, "scheme": "algo"} in away and len(away) == 2
        (bare,) = pages.vdr_view_mode(Search(), {"page": pages.FINDINGS_PAGE}, db_alias="default")["rows"]
        assert {"path": pages.EXCEPTIONS_PAGE, "scheme": "algo"} in every_link(bare["html"])
        assert "FedRAMP class" not in bare["html"] and "Choose" not in bare["html"]  # Most Open Findings takes no class

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-5")
    def test_the_exceptions_page_reads_a_scheme_only_and_asks_for_nothing(self) -> None:
        make("a")
        (row,) = pages.vdr_view_mode(Search(), {"page": pages.EXCEPTIONS_PAGE}, db_alias="default")["rows"]
        assert "Choose" not in row["html"] and row["scheme"] == "algo" and row["scheme_defaulted"] is True
        assert "FedRAMP class" not in row["html"] and "Deviations" not in row["html"]
        assert links(row["html"], pages.EXCEPTIONS_PAGE) == []
        (chosen,) = pages.vdr_view_mode(Search(), {"page": pages.EXCEPTIONS_PAGE, "scheme": "algo"}, db_alias="default")["rows"]
        assert "Choose" not in chosen["html"] and links(chosen["html"], pages.EXCEPTIONS_PAGE) == []

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-3")
    def test_the_default_mode_shows_and_always_says_so(self) -> None:
        row = mode(scheme="algo", fedramp_class="d")
        assert "Showing every open exposure, including those covered by an exception." in row["html"]
        assert "No evaluation is on this grid yet" in row["html"]  # nothing rated anything here

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-4")
    def test_a_scheme_from_the_address_is_escaped_and_the_page_is_one_of_the_two(self) -> None:
        make("a")
        row = mode(scheme='<img src=x onerror="1">')
        assert "<img" not in row["html"] and "&lt;img" in row["html"]
        assert {link["path"] for link in every_link(row["html"])} <= set(pages.PAGES)
        with pytest.raises(ValueError, match="page must be one of"):
            pages.vdr_view_mode(Search(), {"page": "//evil.example/x"}, db_alias="default")
        with pytest.raises(ValueError, match="page must be one of"):
            pages.vdr_view_mode(Search(), {}, db_alias="default")


class TestSeverityByAge:
    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-1")
    def test_a_point_carries_its_age_its_level_and_its_own_deadline(self) -> None:
        widget = package("widget")
        make("old", days=40, pain="N4", reachable=True, exploitable=True, component=widget, owner_kind="host")
        (row,) = [r for r in ages() if r["kind"] == "point"]
        hours = pages.deadline_hours("d", "N4", "lev_irv")
        assert hours is not None
        assert (row["pain"], row["rated"], row["column"], row["age_days"]) == ("N4", True, "lev_irv", 40.0)
        assert row["deadline_days"] == round(hours / 24, 1)
        assert (row["state"], row["state_n"]) == (("past deadline", 2) if 40 * 24 > hours else ("within deadline", 1))
        assert (row["component"], row["owner_kind"], row["deviation"]) == ("widget 1.0", "host", False)
        json.dumps(row)

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-2")
    def test_each_point_is_judged_by_its_own_column_not_the_worst_case(self) -> None:
        """Same level, same age: the one a record says is not likely exploitable has the longer deadline."""
        strict, lenient = pages.deadline_hours("d", "N3", "lev_irv"), pages.deadline_hours("d", "N3", "nlev")
        assert strict is not None and lenient is not None and strict < lenient
        between = (strict + lenient) / 2 / 24
        make("unknown", days=between, pain="N3")  # no analysis record: the worst case
        make("safe", days=between, pain="N3", exploitable=False)
        got = {r["exposure_id"]: r for r in ages() if r["kind"] == "point"}
        states = sorted((r["column"], r["state"]) for r in got.values())
        assert states == [("lev_irv", "past deadline"), ("nlev", "within deadline")]

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-3")
    def test_bands_span_the_shortest_to_the_longest_deadline_of_each_level_and_n1_has_none(self) -> None:
        make("a")
        bands = {r["pain"]: r for r in ages() if r["kind"] == "band"}
        assert sorted(bands) == ["N2", "N3", "N4", "N5"]
        for level, band in bands.items():
            days = sorted(h / 24 for c in ("lev_irv", "lev_nirv", "nlev") if (h := pages.deadline_hours("d", level, c)) is not None)
            assert (band["band_start_days"], band["band_end_days"]) == (round(days[0], 1), round(days[-1], 1))
            assert band["band_span_days"] == round(days[-1] - days[0], 1)
        other = {r["pain"]: r["band_end_days"] for r in ages(fedramp_class="a") if r["kind"] == "band"}
        assert other != {level: band["band_end_days"] for level, band in bands.items()}  # the class changes the bands

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-4")
    def test_low_levels_have_no_deadline_and_an_unrated_exposure_is_plotted_at_the_worst_case(self) -> None:
        make("n1", days=900, pain="N1")
        make("n0", days=900, pain="N0")
        make("none", days=0.01, pain=None)  # a quarter of an hour old: inside even the shortest deadline
        got = sorted((r["pain"], r["rated"], r["state"], r["deadline_days"] is None) for r in ages() if r["kind"] == "point")
        assert got == [("N0", True, "no deadline", True), ("N1", True, "no deadline", True), ("N5", False, "within deadline", False)]
        assert by_key(ages("summary"))["not-rated"]["value"] == 1

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-4")
    def test_an_exposure_with_no_detection_time_is_counted_and_not_plotted(self) -> None:
        make("seen", days=3)
        make("unseen", days=None)
        assert len([r for r in ages() if r["kind"] == "point"]) == 1
        cards = by_key(ages("summary"))
        assert [cards[k]["value"] for k in ("open", "plotted", "no-detection-time")] == [2, 1, 1]
        assert list(cards) == ["open", "plotted", "past-deadline", "not-rated", "no-detection-time", "deviations"]

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-5")
    def test_hide_leaves_out_only_an_exposure_an_exception_covers_and_the_count_stays(self) -> None:
        covered, _ = make("covered", days=5)
        make("plain", days=5)
        cover(covered, "GRC-1")
        shown = [r for r in ages() if r["kind"] == "point"]
        assert sorted(r["deviation"] for r in shown) == [False, True]
        hidden = [r for r in ages(deviations="hide") if r["kind"] == "point"]
        assert [r["deviation"] for r in hidden] == [False]
        for deviations, detail in (("show", "shown in the chart"), ("hide", "hidden from the chart")):
            card = by_key(ages("summary", deviations=deviations))["deviations"]
            assert (card["value"], card["detail"]) == (1, detail)
        assert by_key(ages("summary", deviations="hide"))["plotted"]["value"] == 1
        assert by_key(ages("summary", deviations="hide"))["open"]["value"] == 2

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-5")
    @pytest.mark.parametrize(
        "broken",
        [
            {"outcome": "falsified"},
            {"outcome": None},
            {"verified_hours_ago": 25},
            {"status": "revoked"},
            {"expires_at": (NOW - timedelta(days=1)).isoformat()},
            {"verify_within_hours": None},
        ],
        ids=["falsified", "never checked", "check outside the window", "revoked", "expired", "no window"],
    )
    def test_an_exception_that_does_not_cover_hides_nothing(self, broken: dict[str, Any]) -> None:
        found, _ = make("a", days=5)
        cover(found, "GRC-1", **broken)
        (row,) = [r for r in ages(deviations="hide") if r["kind"] == "point"]
        assert row["deviation"] is False
        assert by_key(ages("summary", deviations="hide"))["deviations"]["value"] == 0

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-5")
    def test_an_exception_must_cover_every_open_finding_of_the_exposure(self) -> None:
        first, x = make("first", days=5)
        second = finding("second", first_detected_at=(NOW - timedelta(days=4)).isoformat())
        create_edge(x, second, EXPOSES)
        cover(first, "GRC-1")
        (row,) = [r for r in ages(deviations="hide") if r["kind"] == "point"]
        assert row["deviation"] is False


class TestMostOpenFindings:
    @pytest.mark.spec("req-fedramp-20x-vdr-page-open-findings-1")
    def test_components_are_ranked_by_open_exposures_and_counted_by_level(self) -> None:
        openssl, zlib = package("openssl"), package("zlib")
        make("a", pain="N5", component=openssl)
        make("b", pain="N3", component=openssl)
        make("c", pain="N3", component=openssl)
        make("d", pain="N4", component=zlib)
        make("e", pain=None, component=zlib)
        make("loose", pain="N5")  # names no component: counted under none
        rows = components()
        assert [(r["component"], r["total"]) for r in rows] == [("openssl 1.0", 3), ("zlib 1.0", 2)]
        assert {k: rows[0][k] for k in ("n0", "n1", "n2", "n3", "n4", "n5", "not_rated")} == {"n0": 0, "n1": 0, "n2": 0, "n3": 2, "n4": 0, "n5": 1, "not_rated": 0}
        assert (rows[1]["n4"], rows[1]["n5"], rows[1]["not_rated"]) == (1, 1, 1)
        assert rows[0]["component_id"] == str(openssl.pk) and rows[0]["component_type"] == "computing_core__package"
        json.dumps(rows)

    @pytest.mark.spec("req-fedramp-20x-vdr-page-open-findings-2")
    def test_the_table_view_adds_a_row_per_owner_kind(self) -> None:
        openssl = package("openssl")
        make("a", component=openssl, owner_kind="host")
        make("b", component=openssl, owner_kind="host")
        make("c", component=openssl, owner_kind="container")
        rows = components("table")
        assert [(r["component"], r["owner_kind"], r["total"]) for r in rows] == [("openssl 1.0", "host", 2), ("openssl 1.0", "container", 1)]
        assert "owner_kind" not in components()[0]

    @pytest.mark.spec("req-fedramp-20x-vdr-page-open-findings-3")
    def test_an_exposure_that_names_two_components_counts_under_each(self) -> None:
        widget, tools = package("widget"), package("tools")
        _, x = make("a", component=widget)
        create_edge(x, tools, AFFECTS_EDGE)
        assert sorted((r["component"], r["total"]) for r in components()) == [("tools 1.0", 1), ("widget 1.0", 1)]

    @pytest.mark.spec("req-fedramp-20x-vdr-page-open-findings-4")
    def test_hide_leaves_a_covered_exposure_out_of_the_counts(self) -> None:
        openssl = package("openssl")
        covered, _ = make("a", component=openssl)
        make("b", component=openssl)
        cover(covered, "GRC-1")
        assert [r["total"] for r in components()] == [2]
        assert [r["total"] for r in components(deviations="hide")] == [1]
        assert [r["total"] for r in components("table", deviations="hide")] == [1]


class TestExceptionAcceptance:
    def accepted(self, **inputs: Any) -> list[dict[str, Any]]:
        given = {"scheme": SCHEME, "now": NOW.isoformat(), **inputs}
        return pages.vdr_exception_acceptance(Search(), given, db_alias="default")["rows"]

    @pytest.mark.spec("req-fedramp-20x-vdr-page-exception-acceptance-1")
    def test_one_row_per_exception_that_covers_an_exposure_whole_with_whether_the_report_counts_it(self) -> None:
        first, _ = make("a")
        second, _ = make("b")
        third, _ = make("c")
        risk = cover(first, "GRC-1", kind="accepted-risk")
        cover(second, "GRC-2", kind="false-positive")
        cover(third, "GRC-3", kind="operational-requirement", outcome="falsified")  # covers nothing
        rows = {r["name"]: r for r in self.accepted()}
        assert sorted(rows) == ["GRC-1", "GRC-2"]
        assert (rows["GRC-1"]["counts_as_accepted"], rows["GRC-1"]["counted"], rows["GRC-1"]["exposures_covered"]) == (True, "yes", 1)
        assert (rows["GRC-2"]["counts_as_accepted"], rows["GRC-2"]["counted"], rows["GRC-2"]["exposures_covered"]) == (False, "no", 1)
        assert rows["GRC-1"]["exception_id"] == str(risk.pk)

    @pytest.mark.spec("req-fedramp-20x-vdr-page-exception-acceptance-2")
    def test_one_exception_is_always_a_row_and_an_unknown_one_is_none(self) -> None:
        found, _ = make("a")
        idle = cover(found, "GRC-9", kind="operational-requirement", outcome=None)
        (row,) = self.accepted(exception_id=str(idle.pk))
        assert (row["counted"], row["exposures_covered"]) == ("yes", 0)
        (unscoped,) = pages.vdr_exception_acceptance(Search(), {"exception_id": str(idle.pk)}, db_alias="default")["rows"]
        assert (unscoped["counted"], unscoped["exposures_covered"], unscoped["scheme"]) == ("yes", 0, "algo")  # the first scheme by name
        for unknown in ("01a2686d-eabb-70a1-9000-5ec4beb863e0", "not-an-id"):
            assert self.accepted(exception_id=unknown) == []


class TestBundle:
    def _nodes(self, entity_type: str) -> list[dict[str, Any]]:
        doc = json.loads(BUNDLE.read_text(encoding="utf-8"))
        return [n for batch in doc["batches"] for n in batch["nodes"] if n["entity"]["entity_type"] == entity_type]

    def _edges(self) -> list[dict[str, Any]]:
        doc = json.loads(BUNDLE.read_text(encoding="utf-8"))
        return [e["edge"] for batch in doc["batches"] for e in batch["edges"]]

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-6")
    @pytest.mark.spec("req-fedramp-20x-vdr-page-open-findings-5")
    def test_the_two_pages_are_at_their_ruled_addresses_with_the_mode_panel_first(self) -> None:
        panels = {p["entity"]["entity_id"]: p["node"] for p in self._nodes("panel")}
        edges = self._edges()
        own = [p for p in self._nodes("page") if p["node"]["slug"] in pages.PAGES]
        assert sorted(p["node"]["slug"] for p in own) == sorted([pages.SEVERITY_PAGE, pages.FINDINGS_PAGE])
        for page in own:
            columns = page["node"]["layout"]["columns"]
            first = min(columns.values(), key=lambda c: c["band"])
            mounted = {
                e["properties"]["hotlink"]["value"]: panels[e["to_entity_id"]]
                for e in edges
                if e["edge_type"] == "USES_PANEL" and e["from_entity_id"] == page["entity"]["entity_id"]
            }
            assert sorted(mounted) == sorted(row["panel-id"] for col in columns.values() for row in col["rows"].values())
            top = mounted[first["rows"]["row-1"]["panel-id"]]
            assert top["view"] == "tap_web/panels/html.html" and top["config"]["field"] == "html"
            charts = [p for p in mounted.values() if p["view"] == "tap_web/panels/chart.html"]
            assert len(charts) == 1

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-6")
    def test_the_severity_chart_is_full_width_with_a_band_and_a_point_series(self) -> None:
        (page,) = [p for p in self._nodes("page") if p["node"]["slug"] == pages.SEVERITY_PAGE]
        (chart,) = [p["node"] for p in self._nodes("panel") if p["node"]["slug"] == "vdr-severity-age-chart"]
        (column,) = [c for c in page["node"]["layout"]["columns"].values() if c["rows"]["row-1"]["panel-id"] == chart["slug"]]
        assert column["width"] == "12fr"
        option = chart["config"]["option"]
        assert option["yAxis"]["type"] == "category" and option["yAxis"]["data"] == ["N0", "N1", "N2", "N3", "N4", "N5"]
        kinds = [s["type"] for s in option["series"]]
        assert kinds == ["bar", "bar", "scatter"]
        assert [s["encode"]["x"] for s in option["series"]] == ["band_start_days", "band_span_days", "age_days"]
        assert option["series"][0]["stack"] == option["series"][1]["stack"]
        (tones,) = [m for m in option["visualMap"] if m["dimension"] == "state_n"]
        assert [piece["value"] for piece in tones["pieces"]] == [0, 1, 2]

    @pytest.mark.spec("req-fedramp-20x-vdr-page-open-findings-5")
    def test_the_findings_chart_stacks_by_level_and_the_table_links_to_the_component(self) -> None:
        (chart,) = [p["node"] for p in self._nodes("panel") if p["node"]["slug"] == "vdr-open-findings-chart"]
        series = chart["config"]["option"]["series"]
        assert [s["encode"]["x"] for s in series] == ["n5", "n4", "n3", "n2", "n1", "n0"]
        assert len({s["stack"] for s in series}) == 1 and all(s["type"] == "bar" for s in series)
        assert chart["config"]["click"]["row_url_template"] == "/object/{component_type}/component--{component_id}/"
        (table,) = [p["node"] for p in self._nodes("panel") if p["node"]["slug"] == "vdr-open-findings-table"]
        fields = [c["field"] for c in table["config"]["columns"]]
        assert fields[:2] == ["component", "owner_kind"] and fields[-1] == "total"
        assert table["config"]["columns"][0]["formatter_params"]["href_template"] == "/object/{data.component_type}/component--{data.component_id}/"

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-6")
    @pytest.mark.parametrize(("bundle", "path"), [("pages", BUNDLE), ("exceptions", EXCEPTIONS_BUNDLE)])
    def test_the_committed_bundle_is_what_the_producer_renders_and_every_key_has_an_id(self, bundle: str, path: Path) -> None:
        from tap_plugin.fedramp_20x_vdr import vdr_pages

        assert path.read_text(encoding="utf-8") == vdr_pages.render(bundle)
        ids = json.loads(path.with_name(path.name.replace(".grift.json", ".ids.json")).read_text(encoding="utf-8"))
        assert sorted(ids) == sorted(vdr_pages.keys(bundle)) and len(set(ids.values())) == len(ids)

    @pytest.mark.spec("req-fedramp-20x-vdr-page-view-mode-7")
    @pytest.mark.parametrize(("path", "count"), [(BUNDLE, 2), (EXCEPTIONS_BUNDLE, 1)])
    def test_the_how_to_read_panels_hold_no_text_and_no_header_and_come_last(self, path: Path, count: int) -> None:
        (batch,) = json.loads(path.read_text(encoding="utf-8"))["batches"]
        assert "deletes" not in batch  # the boot actor cannot delete, so a bundle that retired a panel would not seed
        texts = [n["node"] for n in batch["nodes"] if n["node"].get("view") == "tap_web/panels/text_panel.html"]
        assert len(texts) == count and all(t["config"] == {"hide_header": True, "text": ""} and t["description"] == "" for t in texts)
        emptied = {t["slug"] for t in texts}
        for page in (n["node"] for n in batch["nodes"] if n["entity"]["entity_type"] == "page"):
            slots = [row["panel-id"] for col in sorted(page["layout"]["columns"].values(), key=lambda c: c["band"]) for row in col["rows"].values()]
            assert slots[-1] in emptied and not emptied & set(slots[:-1])

    @pytest.mark.spec("req-fedramp-20x-vdr-page-severity-age-6")
    def test_the_bundle_imports_twice_and_every_field_a_panel_names_is_one_its_search_returns(self) -> None:
        openssl = package("openssl")
        covered, _ = make("a", days=5, component=openssl, owner_kind="host")
        cover(covered, "GRC-1")
        doc = json.loads(BUNDLE.read_text(encoding="utf-8"))
        for _ in range(2):
            result = grift_import(doc)
            assert result.success, result.errors
        panels = {p["entity"]["entity_id"]: p["node"] for p in self._nodes("panel")}
        uses = [e for e in self._edges() if e["edge_type"] == "USES_SEARCH"]
        reading = {i for i, p in panels.items() if p["view"] != "tap_web/panels/text_panel.html"}
        assert sorted(e["from_entity_id"] for e in uses) == sorted(reading) and (len(reading), len(panels)) == (6, 8)
        for edge in uses:
            search = Search.objects.get(entity_id=edge["to_entity_id"])
            given = {k: v for k, v in {**CHOSEN, "exception_id": ""}.items() if k in search.input_schema["properties"]}
            envelope = execute_search(search, given)
            assert envelope["rows"], search.name
            returned = set().union(*(set(row) for row in envelope["rows"]))
            config = panels[edge["from_entity_id"]]["config"]
            wanted = {c["field"] for c in config.get("columns", [])} | {line["field"] for line in config.get("lines", [])}
            wanted |= {config[k] for k in ("title_field", "value_field", "field") if k in config}
            for series in config.get("option", {}).get("series", []):
                wanted |= {v for v in series.get("encode", {}).values() if isinstance(v, str)}
            assert wanted <= returned, (search.name, sorted(wanted - returned))


class TestExceptionsPage:
    """The third page, in a bundle of its own: it mounts two panels compliance_core's bundle seeds."""

    def _doc(self) -> dict[str, Any]:
        return json.loads(EXCEPTIONS_BUNDLE.read_text(encoding="utf-8"))

    def _compliance(self) -> dict[str, Any]:
        from importlib import resources

        return json.loads(resources.files("tap_plugin.compliance_core").joinpath("grift/exception-pages.grift.json").read_text(encoding="utf-8"))

    @pytest.mark.spec("req-fedramp-20x-vdr-page-exception-acceptance-3")
    def test_the_page_mounts_its_three_panels_and_two_of_compliance_cores_by_their_released_ids(self) -> None:
        from tap_plugin.fedramp_20x_vdr import vdr_pages

        (batch,) = self._doc()["batches"]
        (page,) = [n for n in batch["nodes"] if n["entity"]["entity_type"] == "page"]
        assert page["node"]["slug"] == pages.EXCEPTIONS_PAGE
        own = {n["entity"]["entity_id"]: n["node"]["slug"] for n in batch["nodes"] if n["entity"]["entity_type"] == "panel"}
        theirs = {
            n["entity"]["entity_id"]: n["node"]["slug"]
            for b in self._compliance()["batches"]
            for n in b["nodes"]
            if n["entity"]["entity_type"] == "panel"
        }
        mounted = [e["edge"] for e in batch["edges"] if e["edge"]["edge_type"] == "USES_PANEL"]
        slots = [row["panel-id"] for col in sorted(page["node"]["layout"]["columns"].values(), key=lambda c: c["band"]) for row in col["rows"].values()]
        assert slots == ["vdr-exceptions-mode", "vdr-exceptions-accepted", "compliance-exceptions-by-status", "compliance-exceptions-attention", "vdr-exceptions-about"]
        assert sorted(e["properties"]["hotlink"]["value"] for e in mounted) == sorted(slots)
        for edge in mounted:
            slug = edge["properties"]["hotlink"]["value"]
            # Each slot holds the panel of that slug: this bundle's own, or the one compliance_core ships under that id.
            assert {**own, **theirs}[edge["to_entity_id"]] == slug
        assert {theirs[i] for i in vdr_pages.COMPLIANCE_PANELS.values()} == set(vdr_pages.COMPLIANCE_PANELS)
        assert not set(own) & set(theirs)

    @pytest.mark.spec("req-fedramp-20x-vdr-page-exception-acceptance-3")
    def test_the_table_links_each_exception_to_compliance_cores_profile(self) -> None:
        (table,) = [n["node"] for b in self._doc()["batches"] for n in b["nodes"] if n["node"].get("slug") == "vdr-exceptions-accepted"]
        assert [c["field"] for c in table["config"]["columns"]] == ["name", "kind", "counted", "exposures_covered"]
        assert table["config"]["columns"][0]["formatter_params"]["href_template"] == "/compliance/exception?exception_id={data.exception_id}"
        profile = [n["node"]["slug"] for b in self._compliance()["batches"] for n in b["nodes"] if n["entity"]["entity_type"] == "page"]
        assert "/compliance/exception" in profile

    @pytest.mark.spec("req-fedramp-20x-vdr-page-exception-acceptance-3")
    def test_it_imports_after_compliance_cores_bundle_and_its_searches_run(self) -> None:
        found, _ = make("a")
        cover(found, "GRC-1")
        assert grift_import(self._compliance()).success
        for _ in range(2):
            result = grift_import(self._doc())
            assert result.success, result.errors
        (batch,) = self._doc()["batches"]
        searches = {n["node"]["definition"]["runner_key"].split(":")[1]: n["entity"]["entity_id"] for n in batch["nodes"] if n["entity"]["entity_type"] == "search"}
        rows = execute_search(Search.objects.get(entity_id=searches["vdr-exception-acceptance"]), {"scheme": SCHEME})["rows"]
        assert [(r["name"], r["counted"], r["exposures_covered"]) for r in rows] == [("GRC-1", "yes", 1)]
        assert execute_search(Search.objects.get(entity_id=searches["vdr-exception-acceptance"]), {})["rows"] == rows  # the first scheme by name
        (mode_row,) = execute_search(Search.objects.get(entity_id=searches["vdr-view-mode"]), {})["rows"]
        assert mode_row["page"] == pages.EXCEPTIONS_PAGE and mode_row["scheme"] == SCHEME and "Choose" not in mode_row["html"]
