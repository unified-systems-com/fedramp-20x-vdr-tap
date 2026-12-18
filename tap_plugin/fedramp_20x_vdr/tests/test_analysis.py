"""The analysis records and their resolution (`req-fedramp-20x-vdr-reachability`, `-exploitability`).

Every value is invented. Each test builds a small grid through the service layer: exposures with their owner and container
edges, and records naming one target each.
"""

from __future__ import annotations

from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.fedramp_20x_vdr import analysis
from tap_plugin.fedramp_20x_vdr.analysis import (
    analysis_problems,
    factor_sources,
    resolve_exploitability,
    resolve_reachability,
    vdr_analysis_check,
)
from tap_plugin.fedramp_20x_vdr.tests.grid import evidence, exposure, finding, node

from tap_grid.models import Entity, Search
from tap_grid.services import create_edge, create_node, delete_edge_by_entity, delete_node

REACH = "fedramp_20x_vdr__network_reachability"
EXPLOIT = "fedramp_20x_vdr__likely_exploitability"
C = "computing_core__"
EARLY = "2026-09-01T00:00:00+00:00"
LATE = "2026-11-01T00:00:00+00:00"

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


def host(stable_id: str, kind: str = "server") -> Entity:
    return node(C + "host", {"stable_id": stable_id, "kind": kind}, dimensions={"tap.computing.host_type": "assert"})


def program(name: str) -> Entity:
    from tap_plugin.computing_core.references import runner_ref

    runs_on = runner_ref(C + "host", {"dimension:tap.computing.host_type": "assert", "stable_id": f"runner-{name}"})
    return node(C + "program", {"program_name": name, "runs_on": runs_on, "path": f"/usr/bin/{name}", "entry": ""})


def record(kind: str, analyzer: str, value: bool, *targets: Entity, key: str | None = None,
           analyzed_at: str = LATE, analysis_body: dict[str, Any] | None = None) -> Entity:  # fmt: skip
    """A record of ``kind`` naming each target by its level's edge (several targets make a malformed record)."""
    flag = "reachable" if kind == REACH else "likely_exploitable"
    made = node(
        kind,
        {
            "analyzer": analyzer,
            "analyzer_key": key or f"{analyzer}-{'-'.join(str(t.pk) for t in targets)}",
            flag: value,
            "analysis": analysis_body if analysis_body is not None else {"why": "invented"},
            "analyzed_at": analyzed_at,
        },
    )
    for target in targets:
        create_edge(made, target, _edge_for(target))
    return made


def _edge_for(target: Entity) -> str:
    if target.entity_type == "fedramp_20x_vdr__vdr_exposure":
        return "ANALYZES_EXPOSURE__fedramp_20x_vdr"
    if target.entity_type == C + "program":
        return "ANALYZES_PROGRAM__fedramp_20x_vdr"
    if target.entity_type == C + "host" and _is_container(target):
        return "ANALYZES_CONTAINER__fedramp_20x_vdr"
    return "ANALYZES_HOST__fedramp_20x_vdr"


def _is_container(target: Entity) -> bool:
    from tap_plugin.computing_core.models import Host

    return Host.objects.get(entity=target).kind == "container"


class Estate:
    """One exposure under a program owner in a container, and one under a host owner."""

    def __init__(self) -> None:
        self.program = program("web")
        self.container = host("ctr-1", kind="container")
        self.host = host("vm-1")
        f1, f2 = finding("f-1"), finding("f-2")
        self.in_container = exposure(f1, owner_kind="program", owner_ref="p", container_ref="c")
        create_edge(self.in_container, self.program, "OWNED_BY_PROGRAM__fedramp_20x_vdr")
        create_edge(self.in_container, self.container, "RUNS_IN_CONTAINER__fedramp_20x_vdr")
        self.on_host = exposure(f2, owner_kind="host", owner_ref="h")
        create_edge(self.on_host, self.host, "OWNED_BY_HOST__fedramp_20x_vdr")


class TestShape:
    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-1")
    @pytest.mark.parametrize("kind", [REACH, EXPLOIT])
    def test_the_key_is_the_analyzer_and_its_key(self, kind: str) -> None:
        import uuid

        from tap_grid.grift import grift_import
        from tap_grid.grift.upgrade import build_header

        flag = "reachable" if kind == REACH else "likely_exploitable"
        name = ("Reachability by " if kind == REACH else "Exploitability by ") + "scanner-x"

        def send(analyzer: str, key: str, value: bool) -> str:
            document: dict[str, Any] = {"_reserved": {}, "batches": [{
                "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": "t", "dimensions": {}},
                "batch_node": {"name": "t", "description": "", "source": "test"},
                "nodes": [{"entity": {"ref": "n", "entity_type": kind, "dimensions": {},
                                      "name": name.replace("scanner-x", analyzer)},
                           "node": {"analyzer": analyzer, "analyzer_key": key, flag: value, "analysis": {},
                                    "analyzed_at": LATE}}],
                "edges": [],
            }]}  # fmt: skip
            document["metadata"] = build_header(document)
            result = grift_import(document)
            assert result.success, [e.message for e in result.errors]
            return str(result.imported_batches[0].resolved_refs["n"])

        first = send("scanner-x", "k1", True)
        assert send("scanner-x", "k1", False) == first
        assert send("scanner-y", "k1", True) != first
        model = vdr.NetworkReachability if kind == REACH else vdr.LikelyExploitability
        assert getattr(model.objects.get(entity_id=first), flag) is False

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-1")
    @pytest.mark.spec("req-fedramp-20x-vdr-exploitability-1")
    @pytest.mark.parametrize("kind", [REACH, EXPLOIT])
    @pytest.mark.parametrize(
        "drop",
        ["analyzer", "analyzer_key", "flag", "analysis", "analyzed_at"],
    )
    def test_a_write_missing_a_field_is_refused(self, kind: str, drop: str) -> None:
        flag = "reachable" if kind == REACH else "likely_exploitable"
        payload = {"analyzer": "a", "analyzer_key": "k", flag: True, "analysis": {}, "analyzed_at": LATE}
        payload.pop(flag if drop == "flag" else drop)
        assert not create_node(kind, payload).success

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-1")
    @pytest.mark.parametrize("kind", [REACH, EXPLOIT])
    @pytest.mark.parametrize("bad", [{"flag": "yes"}, {"flag": None}, {"analysis": ["a list"]}, {"analysis": "text"}])
    def test_a_non_boolean_flag_or_a_non_object_analysis_is_refused(self, kind: str, bad: dict[str, Any]) -> None:
        flag = "reachable" if kind == REACH else "likely_exploitable"
        payload = {"analyzer": "a", "analyzer_key": "k", flag: True, "analysis": {}, "analyzed_at": LATE}
        for k, v in bad.items():
            payload[flag if k == "flag" else k] = v
        assert not create_node(kind, payload).success

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-2")
    @pytest.mark.parametrize("kind", [REACH, EXPLOIT])
    def test_analysis_is_unbounded(self, kind: str) -> None:
        body = {"notes": "x" * (3 * 1024 * 1024)}
        made = record(kind, "person:alice", False, key="big", analysis_body=body)
        model = vdr.NetworkReachability if kind == REACH else vdr.LikelyExploitability
        assert model.objects.get(entity=made).analysis == body

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-1")
    @pytest.mark.parametrize("kind", [REACH, EXPLOIT])
    def test_the_key_columns_are_unbounded(self, kind: str) -> None:
        """Random, incompressible values far past a btree entry's limit (about 2,700 bytes) are stored: no btree
        indexes either key column (found in review of fedramp-20x-vdr-tap#111)."""
        import secrets

        analyzer, long_key = secrets.token_hex(3000), secrets.token_hex(5000)
        made = record(kind, analyzer, True, key=long_key)
        model = vdr.NetworkReachability if kind == REACH else vdr.LikelyExploitability
        row = model.objects.get(entity=made)
        assert (row.analyzer, row.analyzer_key) == (analyzer, long_key)


class TestReachability:
    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-3")
    def test_the_most_specific_level_decides(self) -> None:
        e = Estate()
        record(REACH, "scanner-x", True, e.host)
        low = record(REACH, "person:alice", False, e.on_host)
        got = resolve_reachability([str(e.on_host.pk)])[str(e.on_host.pk)]
        assert (got.value, got.level, got.record_ids) == (False, "exposure", (str(low.pk),))

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-3")
    def test_program_beats_container_on_an_exposure_owned_by_a_program_in_a_container(self) -> None:
        e = Estate()
        record(REACH, "scanner-x", True, e.container)
        record(REACH, "scanner-y", False, e.program)
        got = resolve_reachability([str(e.in_container.pk)])[str(e.in_container.pk)]
        assert (got.value, got.level) == (False, "program")

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-4")
    def test_reachable_wins_among_peers(self) -> None:
        e = Estate()
        yes = record(REACH, "scanner-x", True, e.container)
        no = record(REACH, "scanner-y", False, e.container)
        got = resolve_reachability([str(e.in_container.pk)])[str(e.in_container.pk)]
        assert got.value is True and got.level == "container"
        assert set(got.record_ids) == {str(yes.pk), str(no.pk)}
        assert got.analyzers == ("scanner-x", "scanner-y")

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-5")
    def test_no_record_is_none(self) -> None:
        e = Estate()
        got = resolve_reachability([str(e.on_host.pk), str(e.in_container.pk)])
        assert all(r.value is None and r.level is None and r.record_ids == () for r in got.values())

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-6")
    def test_an_exposure_record_lapses_on_reopen_and_a_host_record_does_not(self) -> None:
        e = Estate()
        record(REACH, "person:alice", False, e.on_host, analyzed_at=EARLY)  # before OPENED_AT (2026-10-01)
        got = resolve_reachability([str(e.on_host.pk)])[str(e.on_host.pk)]
        assert got.value is None
        record(REACH, "person:alice", False, e.host, analyzed_at=EARLY)
        got = resolve_reachability([str(e.on_host.pk)])[str(e.on_host.pk)]
        assert (got.value, got.level) == (False, "host")

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-7")
    def test_a_person_is_an_analyzer_and_needs_no_evidence(self) -> None:
        e = Estate()
        record(REACH, "person:alice", False, e.on_host, analysis_body={"basis": "behind the bastion, port closed"})
        assert resolve_reachability([str(e.on_host.pk)])[str(e.on_host.pk)].value is False

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-8")
    def test_a_record_with_two_targets_or_none_resolves_for_nothing_and_is_listed(self) -> None:
        e = Estate()
        two = record(REACH, "scanner-x", False, e.on_host, e.host)
        none = record(EXPLOIT, "scanner-x", False, key="orphan")
        good = record(REACH, "scanner-z", False, e.in_container)
        assert resolve_reachability([str(e.on_host.pk)])[str(e.on_host.pk)].value is None
        problems = {r["record_id"]: r["problem"] for r in analysis_problems()}
        assert problems == {str(two.pk): "several_targets", str(none.pk): "no_target"}
        assert str(good.pk) not in problems
        rows = vdr_analysis_check(Search(), {}, db_alias="default")["rows"]
        assert {r["record_id"] for r in rows} == {str(two.pk), str(none.pk)}
        with pytest.raises(ValueError, match="unknown input"):
            vdr_analysis_check(Search(), {"x": 1}, db_alias="default")

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-9")
    def test_evidence_is_audit_only(self) -> None:
        e = Estate()
        made = record(REACH, "person:alice", False, e.on_host)
        before = resolve_reachability([str(e.on_host.pk)])
        proof = evidence("pcap")
        cited = create_edge(made, proof, "CITES_ANALYSIS_EVIDENCE__fedramp_20x_vdr")
        assert resolve_reachability([str(e.on_host.pk)]) == before
        assert delete_edge_by_entity(cited.entity_id).success
        assert resolve_reachability([str(e.on_host.pk)]) == before

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-10")
    def test_tombstoning_the_only_record_returns_the_exposure_to_none(self) -> None:
        e = Estate()
        made = record(REACH, "person:alice", False, e.on_host)
        assert resolve_reachability([str(e.on_host.pk)])[str(e.on_host.pk)].value is False
        assert delete_node(made.pk).success
        assert resolve_reachability([str(e.on_host.pk)])[str(e.on_host.pk)].value is None

    def test_a_program_owner_with_no_container_reads_the_host_that_runs_it(self) -> None:
        p, h = program("cron"), host("vm-9")
        create_edge(h, p, "RUNS_PROGRAM__computing_core")
        x = exposure(finding("f-9"), owner_kind="program", owner_ref="p9")
        create_edge(x, p, "OWNED_BY_PROGRAM__fedramp_20x_vdr")
        record(REACH, "scanner-x", False, h)
        got = resolve_reachability([str(x.pk)])[str(x.pk)]
        assert (got.value, got.level) == (False, "host")

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-11")
    def test_the_read_is_a_fixed_number_of_queries(self, django_assert_max_num_queries: Any) -> None:
        def build(n: int) -> list[str]:
            ids = []
            for i in range(n):
                h = host(f"q-{n}-{i}")
                x = exposure(finding(f"q-{n}-{i}"), owner_kind="host", owner_ref=f"h{n}-{i}")
                create_edge(x, h, "OWNED_BY_HOST__fedramp_20x_vdr")
                record(REACH, "scanner-x", i % 2 == 0, h)
                record(REACH, "person:alice", False, x)
                ids.append(str(x.pk))
            return ids

        small, large = build(2), build(12)
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        with CaptureQueriesContext(connection) as few:
            resolve_reachability(small)
        with django_assert_max_num_queries(len(few.captured_queries)):
            resolve_reachability(large)


class TestExploitability:
    @pytest.mark.spec("req-fedramp-20x-vdr-exploitability-2")
    def test_another_analyzer_beats_kev_epss_on_the_exposure(self) -> None:
        e = Estate()
        record(EXPLOIT, "kev_epss", True, e.on_host)
        record(EXPLOIT, "person:alice", False, e.on_host)
        got = resolve_exploitability([str(e.on_host.pk)])[str(e.on_host.pk)]
        assert (got.value, got.analyzers) == (False, ("person:alice",))
        record(EXPLOIT, "kev_epss", False, e.in_container)
        record(EXPLOIT, "scanner-x", True, e.in_container)
        assert resolve_exploitability([str(e.in_container.pk)])[str(e.in_container.pk)].value is True

    @pytest.mark.spec("req-fedramp-20x-vdr-exploitability-2")
    def test_another_analyzer_at_any_level_beats_kev_epss(self) -> None:
        """Q202b: kev_epss is a fallback only when no other record exists at any level."""
        e = Estate()
        record(EXPLOIT, "kev_epss", True, e.on_host)
        record(EXPLOIT, "person:alice", False, e.host)
        got = resolve_exploitability([str(e.on_host.pk)])[str(e.on_host.pk)]
        assert (got.value, got.level, got.analyzers) == (False, "host", ("person:alice",))

    @pytest.mark.spec("req-fedramp-20x-vdr-exploitability-2")
    def test_kev_epss_counts_when_nothing_else_does(self) -> None:
        e = Estate()
        made = record(EXPLOIT, "kev_epss", False, e.on_host)
        got = resolve_exploitability([str(e.on_host.pk)])[str(e.on_host.pk)]
        assert (got.value, got.level, got.record_ids) == (False, "exposure", (str(made.pk),))

    @pytest.mark.spec("req-fedramp-20x-vdr-exploitability-1")
    def test_same_shape_as_reachability(self) -> None:
        e = Estate()
        record(EXPLOIT, "scanner-x", True, e.host)
        record(EXPLOIT, "person:alice", False, e.on_host, analyzed_at=EARLY)  # lapsed
        got = resolve_exploitability([str(e.on_host.pk)])[str(e.on_host.pk)]
        assert (got.value, got.level) == (True, "host")
        assert analysis.KEV_EPSS_ANALYZER == "kev_epss"


class TestFactorSources:
    def test_flags_come_from_records_and_pain_from_the_method(self, method_registry: Any) -> None:
        from tap_plugin.fedramp_20x_vdr.tests.grid import back_with_input, evaluation

        method_registry.register_method(
            scheme="algo", evaluator="algo", collector=("tests", "algo"), documented_defaults=()
        )
        e = Estate()
        made = record(REACH, "person:alice", False, e.on_host)
        ev = evaluation(e.on_host, "algo", pain="N2", evaluator="algo", evaluated_at=LATE)
        back_with_input(ev, "pain")
        got = factor_sources([str(e.on_host.pk)], scheme="algo")[str(e.on_host.pk)]
        assert got["internet_reachable"] == {
            "value": False, "basis": "record", "level": "exposure", "record_ids": [str(made.pk)],
            "analyzers": ["person:alice"], "evaluation_id": None,
        }  # fmt: skip
        assert got["likely_exploitable"]["value"] is None and got["likely_exploitable"]["basis"] is None
        assert got["pain"] == {
            "value": "N2", "basis": "method", "level": None, "record_ids": [], "analyzers": [], "evaluation_id": str(ev.pk),
        }  # fmt: skip


class TestAsOf:
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_a_record_made_or_analyzed_after_the_instant_is_not_read(self) -> None:
        """A report generated at T resolves without records written, or analyzed, after T (review of #112)."""
        from datetime import UTC, datetime, timedelta

        e = Estate()
        record(REACH, "person:alice", False, e.on_host, key="before", analyzed_at=LATE)
        just_after_write = datetime.now(UTC)
        got = resolve_reachability([str(e.on_host.pk)], as_of=just_after_write)[str(e.on_host.pk)]
        assert got.value is False  # written and analyzed before the instant
        before_any = datetime(2026, 10, 15, tzinfo=UTC)
        assert resolve_reachability([str(e.on_host.pk)], as_of=before_any)[str(e.on_host.pk)].value is None
        later = (datetime.now(UTC) + timedelta(days=1)).isoformat()
        record(EXPLOIT, "person:bob", False, e.on_host, key="future", analyzed_at=later)
        assert resolve_exploitability([str(e.on_host.pk)], as_of=just_after_write)[str(e.on_host.pk)].value is None
        assert resolve_exploitability([str(e.on_host.pk)])[str(e.on_host.pk)].value is False

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_a_record_rewritten_after_the_instant_reads_as_not_analyzed(self) -> None:
        """Even with a backdated analyzed_at, a rewrite after the instant never makes the earlier answer better."""
        from datetime import UTC, datetime

        from tap_grid.services import patch_node

        e = Estate()
        made = record(REACH, "person:alice", True, e.on_host, key="r1", analyzed_at=LATE)
        instant = datetime.now(UTC)
        assert patch_node(made.pk, {"reachable": False}).success  # analyzed_at still LATE, before the instant
        assert resolve_reachability([str(e.on_host.pk)], as_of=instant)[str(e.on_host.pk)].value is None
        assert resolve_reachability([str(e.on_host.pk)])[str(e.on_host.pk)].value is False

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_pain_written_after_the_instant_backs_nothing(self, method_registry: Any) -> None:
        from datetime import UTC, datetime

        from tap_plugin.fedramp_20x_vdr.evaluations import backed_pain
        from tap_plugin.fedramp_20x_vdr.tests.grid import back_with_input, evaluation

        method_registry.register_method(scheme="algo", evaluator="algo", collector=("tests", "algo"), documented_defaults=())
        e = Estate()
        instant = datetime.now(UTC)
        ev = evaluation(e.on_host, "algo", pain="N2", evaluator="algo", evaluated_at=LATE)
        back_with_input(ev, "pain")
        x = str(e.on_host.pk)
        assert backed_pain([x], scheme="algo", as_of=instant)[x] is None
        assert backed_pain([x], scheme="algo")[x] == "N2"
        assert backed_pain([x], scheme="algo", as_of=datetime.now(UTC))[x] == "N2"

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_a_target_edge_made_after_the_instant_attaches_nothing(self) -> None:
        """Review of #112 round 3: a later owner edge cannot attach an older host record to an earlier report."""
        from datetime import UTC, datetime

        h = host("vm-late")
        record(REACH, "scanner-x", False, h)
        x = exposure(finding("f-late"), owner_kind="host", owner_ref="hl")
        instant = datetime.now(UTC)
        create_edge(x, h, "OWNED_BY_HOST__fedramp_20x_vdr")
        assert resolve_reachability([str(x.pk)], as_of=instant)[str(x.pk)].value is None
        assert resolve_reachability([str(x.pk)])[str(x.pk)].value is False

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_an_evaluation_linked_or_dated_after_the_instant_backs_nothing(self, method_registry: Any) -> None:
        from datetime import UTC, datetime, timedelta

        from tap_plugin.fedramp_20x_vdr.evaluations import backed_pain
        from tap_plugin.fedramp_20x_vdr.tests.grid import back_with_input, evaluation

        method_registry.register_method(scheme="algo", evaluator="algo", collector=("tests", "algo"), documented_defaults=())
        e = Estate()
        unlinked = evaluation(e.on_host, "algo", edge=False, pain="N2", evaluator="algo", evaluated_at=LATE)
        back_with_input(unlinked, "pain")
        instant = datetime.now(UTC)
        create_edge(unlinked, e.on_host, "EVALUATES_EXPOSURE__fedramp_20x_vdr")
        x = str(e.on_host.pk)
        assert backed_pain([x], scheme="algo", as_of=instant)[x] is None
        assert backed_pain([x], scheme="algo")[x] == "N2"
        future = (datetime.now(UTC) + timedelta(days=2)).isoformat()
        dated = evaluation(e.in_container, "algo", pain="N3", evaluator="algo", evaluated_at=future)
        back_with_input(dated, "pain")
        y = str(e.in_container.pk)
        assert backed_pain([y], scheme="algo", as_of=datetime.now(UTC))[y] is None
