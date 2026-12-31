"""Exposures and the exposure collector (`req-fedramp-20x-vdr-exposure`, `-exposure-collector`).

Each test builds a small estate with computing_core's real types (containers are hosts that run an image host; image hosts
install packages; programs run root packages) and runs the collector end to end through `run_collection`.
computing_core's `program` is keyed by `(runs_on, program_name, path, entry)` (Q151), so a program owner is referenced.
The degradation rule (`-exposure-4`) is exercised with computing_core's KEYLESS `application_flow` standing in for a
container or component whose type declares no natural key.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
from tap_cares.run_context import CollectionContext
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.computing_core.package_identity import NO_DISTRO
from tap_plugin.fedramp_20x_vdr import exposures
from tap_plugin.fedramp_20x_vdr.collectors.vdr_exposures import collector as module
from tap_plugin.fedramp_20x_vdr.collectors.vdr_exposures.collector import VdrExposuresCollector
from tap_plugin.fedramp_20x_vdr.exposures import node_ref, open_exposure_rows
from tap_plugin.fedramp_20x_vdr.searches import reach

from tap.pytest_harness import isolated_registry
from tap_cares.models import Collector
from tap_plugin.fedramp_20x_vdr.tests._report import entries, summary_of
from tap_cares.registry import collector_registry, reconcile_collector_nodes, register_collector
from tap_cares.services import run_collection
from tap_cares.tests.fakes import seed_test_configurations
from tap_grid.grift.upgrade import build_header
from tap_grid.models import Edge, Entity
from tap_grid.services import create_edge, create_node, delete_edge_by_entity, patch_node

FINDING = "compliance_core__compliance_finding"
VULN = "compliance_core__compliance_vulnerability"
EXPOSURE = "fedramp_20x_vdr__vdr_exposure"
CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"
CARRIES = "CARRIES_COMPLIANCE_FINDING__compliance_core"
C = "computing_core__"
HOST_TYPE = "dimension:tap.computing.host_type"

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


def _node(type_slug: str, payload: dict[str, Any], dimensions: dict[str, str] | None = None) -> Entity:
    made = create_node(type_slug, payload, dimensions=dimensions)
    assert made.success, made.errors
    return Entity.objects.get(pk=made.entity_id)


def _edge(src: Entity, name: str, dst: Entity) -> Edge:
    return create_edge(src, dst, f"{name}__computing_core")


class World:
    def __init__(self) -> None:
        self.vuln = _node(VULN, {"vuln_id": "CVE-2026-1", "title": "t"})
        self.n = 0

    def package(self, name: str) -> Entity:
        return _node(C + "package", {"ecosystem": "pypi", "distro": NO_DISTRO, "name": name, "version": "1.0"})

    def program(self, name: str, runs_on: str | None = None, entry: str = "") -> Entity:
        """A program. ``runs_on`` is the reference of the node that runs it (computing_core's program key); by default
        a stand-in host reference unique to this program, since reach follows RUNS_PROGRAM edges, not ``runs_on``."""
        self.n += 1
        if runs_on is None:
            from tap_plugin.computing_core.references import runner_ref

            runs_on = runner_ref(C + "host", {"dimension:tap.computing.host_type": "assert", "stable_id": f"runner-{self.n}"})
        return _node(C + "program", {"program_name": name, "runs_on": runs_on, "path": f"/usr/bin/{name}", "entry": entry})

    def unkeyed_container(self, name: str, image: Entity) -> Entity:
        """A container of a type that declares no natural key (computing_core's KEYLESS application_flow stands in:
        whatever runs an image is a container), so it cannot be referenced."""
        container = _node(C + "application_flow", {"name": name})
        _edge(container, "RUNS_IMAGE", image)
        return container

    def host(self, stable_id: str) -> Entity:
        return _node(C + "host", {"stable_id": stable_id, "kind": "container"}, dimensions={"tap.computing.host_type": "assert"})

    def container(self, name: str, image: Entity) -> Entity:
        container = self.host(f"container-{name}")
        _edge(container, "RUNS_IMAGE", image)
        return container

    def finding(self, component: Entity, key: str) -> Entity:
        finding = _node(FINDING, {"source": "t", "source_key": key, "name": key, "status": "open"})
        create_edge(finding, self.vuln, CONCERNS)
        create_edge(component, finding, CARRIES)
        return finding

    def image_with(self, package: Entity, name: str = "img") -> Entity:
        image = self.host(f"image-{name}")
        _edge(image, "INSTALLS_PACKAGE", package)
        return image


def host_ref(stable_id: str) -> str:
    return node_ref(C + "host", {HOST_TYPE: "assert", "stable_id": stable_id})


def package_ref(name: str) -> str:
    return node_ref(C + "package", {"ecosystem": "pypi", "distro": NO_DISTRO, "name": name, "version": "1.0"})


@pytest.fixture
def isolate_collector_registry() -> Iterator[None]:
    with isolated_registry(collector_registry):
        yield


def _collector() -> Collector:
    register_collector(
        key="vdr-exposures",
        cls=VdrExposuresCollector,
        scope="tap_plugin.fedramp_20x_vdr.tests",
        name="VDR exposures fixture",
        description="fixture",
    )
    reconcile_collector_nodes()
    # As the plugin seed ships it: the collector retires nothing, so authority is off and the budget is 0.
    seed_test_configurations(reconcile_authority=False, reconcile_budget=0)
    return Collector.objects.get(collector_registry="tap_plugin.fedramp_20x_vdr.tests:vdr-exposures")


def _run(collector: Collector, *, ok: bool = True) -> Any:
    job = run_collection(collector)
    job.refresh_from_db()
    expected = ("complete", "complete") if ok else ("failed", "failed")
    assert (job.status, job.conclusion) == expected, (job.status, job.conclusion, job.report)
    return job


def _exposures() -> dict[tuple[str, str, str], Any]:
    """Live exposures by (finding_source_key, owner_kind, container_ref)."""
    return {(x.finding_source_key, x.owner_kind, x.container_ref): x for x in vdr.VdrExposure.objects.live()}


def _targets(x: Any, edge_type: str) -> list[str]:
    return sorted(str(e.to_entity_id) for e in Edge.objects.filter(edge_type=edge_type, from_entity_id=x.entity_id))


def _codes(job: Any, level: str) -> list[str]:
    return [m.get("message_code") for m in entries(job, level)]


class TestNodeReference:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-2")
    def test_the_reference_is_canonical_json_of_type_and_key(self) -> None:
        ref = node_ref("t__x", {"b": "2", "a": "ü"})
        assert ref == '{"key":{"a":"ü","b":"2"},"type":"t__x"}'
        assert ref == json.dumps(json.loads(ref), sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-2")
    def test_a_node_is_referenced_by_its_models_natural_key_including_a_dimension_entry(self) -> None:
        w = World()
        host, package = w.host("h1"), w.package("django")
        refs = exposures.references([str(host.pk), str(package.pk)])
        assert refs[str(host.pk)].ref == host_ref("h1")
        assert refs[str(package.pk)].ref == package_ref("django")

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-4")
    def test_a_type_with_no_natural_key_cannot_be_referenced(self) -> None:
        flow = _node(C + "application_flow", {"name": "flow"})  # declares NATURAL_KEY = KEYLESS
        got = exposures.references([str(flow.pk)])[str(flow.pk)]
        assert (got.entity_type, got.ref) == (C + "application_flow", None)

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-2")
    def test_a_program_is_referenced_by_its_key(self) -> None:
        w = World()
        runner = host_ref("container-web")
        program = w.program("gunicorn", runs_on=runner, entry="-m gunicorn")
        got = exposures.references([str(program.pk)])[str(program.pk)]
        assert got.ref == node_ref(
            C + "program", {"runs_on": runner, "program_name": "gunicorn", "path": "/usr/bin/gunicorn", "entry": "-m gunicorn"}
        )


class TestModel:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-2")
    def test_the_key_is_declared(self) -> None:
        assert vdr.VdrExposure.NATURAL_KEY == (
            "finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref",
        )  # fmt: skip

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-5")
    @pytest.mark.parametrize(("status", "ok"), [("open", True), ("closed", True), ("resolved", False), ("", False)])
    def test_status_is_open_or_closed(self, status: str, ok: bool) -> None:
        payload = {
            "finding_source": "t", "finding_source_key": "k", "component_ref": "", "owner_kind": "none",
            "owner_ref": "", "container_ref": "", "status": status, "opened_at": "2026-11-29T00:00:00+00:00",
        }  # fmt: skip
        assert create_node(EXPOSURE, payload).success is ok

    @pytest.mark.parametrize("bad", [{"owner_kind": "team"}, {"opened_at": None}, {"opened_at": "soon"}])
    def test_other_values_are_checked(self, bad: dict[str, Any]) -> None:
        payload = {
            "finding_source": "t", "finding_source_key": "k", "component_ref": "", "owner_kind": "none",
            "owner_ref": "", "container_ref": "", "status": "open", "opened_at": "2026-11-29T00:00:00+00:00", **bad,
        }  # fmt: skip
        assert not create_node(EXPOSURE, payload).success


class TestEqualsTheReach:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-1")
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-3")
    @pytest.mark.spec("req-fedramp-20x-vdr-collector-10")
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-1")
    def test_a_finding_in_an_image_three_containers_run_is_three_exposures_with_their_edges(
        self, isolate_collector_registry: Any
    ) -> None:
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        containers = [w.container(n, image) for n in ("a", "b", "c")]
        finding = w.finding(package, "f1")
        job = _run(_collector())
        got = _exposures()
        assert sorted(got) == [("f1", "container", host_ref(f"container-{n}")) for n in ("a", "b", "c")]
        for container in containers:
            x = got[("f1", "container", host_ref(f"container-{vdr_name(container)}"))]
            assert (x.status, x.component_ref, x.owner_ref) == ("open", package_ref("openssl"), x.container_ref)
            assert x.opened_at is not None
            assert _targets(x, exposures.EXPOSES_EDGE) == [str(finding.pk)]
            assert _targets(x, exposures.AFFECTS_EDGE) == [str(package.pk)]
            assert _targets(x, exposures.RUNS_IN_EDGE) == [str(container.pk)]
            assert _targets(x, exposures.OWNED_BY_EDGE) == [], "a container owner gets no second edge"
            assert Entity.objects.get(pk=x.entity_id).name == f"f1 on {container.name}"
        assert "3 new exposure" in summary_of(job)
        # req-fedramp-20x-vdr-collector-10: no scopes, and the run's own counts on the report.
        assert job.report["scopes_declared"] == "none"
        assert job.report["counts"]["component"] == {
            "new": 3, "closed": 0, "reopened": 0, "edges_added": 0, "edges_moved": 0, "open": 3,
            "superseded": 0, "superseded_marks_removed": 0,
        }  # fmt: skip

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-3")
    def test_a_finding_with_no_carrier_is_one_none_exposure_with_only_its_finding_edge(
        self, isolate_collector_registry: Any
    ) -> None:
        w = World()
        finding = _node(FINDING, {"source": "t", "source_key": "bare", "name": "bare", "status": "open"})
        create_edge(finding, w.vuln, CONCERNS)
        _run(_collector())
        (x,) = _exposures().values()
        assert (x.component_ref, x.owner_kind, x.owner_ref, x.container_ref) == ("", "none", "", "")
        assert _targets(x, exposures.EXPOSES_EDGE) == [str(finding.pk)]
        for edge in (exposures.AFFECTS_EDGE, exposures.RUNS_IN_EDGE, exposures.OWNED_BY_EDGE):
            assert _targets(x, edge) == []

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-2")
    def test_a_second_run_with_nothing_changed_emits_nothing(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        w = World()
        package = w.package("openssl")
        w.container("a", w.image_with(package))
        w.finding(package, "f1")
        collector = _collector()
        _run(collector)
        before = {k: Entity.objects.get(pk=x.entity_id).version for k, x in _exposures().items()}
        submitted: list[Any] = []
        monkeypatch.setattr(CollectionContext, "submit_grift", lambda self, doc, **kw: submitted.append(doc))
        job = _run(collector)
        assert submitted == [] and "No changes" in summary_of(job)
        assert {k: Entity.objects.get(pk=x.entity_id).version for k, x in _exposures().items()} == before

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-5")
    def test_it_submits_one_batch_under_cores_header(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        w = World()
        package = w.package("openssl")
        w.container("a", w.image_with(package))
        w.finding(package, "f1")
        calls: list[Any] = []
        original = CollectionContext.submit_grift

        def spy(self: Any, document: Any, **kwargs: Any) -> Any:
            calls.append((len(document["batches"]), document["metadata"] == build_header(document), kwargs))
            return original(self, document, **kwargs)

        monkeypatch.setattr(CollectionContext, "submit_grift", spy)
        _run(_collector())
        assert calls == [(1, True, {})]


def vdr_name(container: Entity) -> str:
    from tap_plugin.computing_core.models import Host

    return Host.objects.get(entity=container).stable_id.removeprefix("container-")


class TestDegradation:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-3")
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-1")
    def test_a_program_owner_is_referenced_and_gets_its_edge(self, isolate_collector_registry: Any) -> None:
        w = World()
        root = w.package("tap")
        container = w.container("web", w.image_with(root))
        program = w.program("tap-web", runs_on=host_ref("container-web"))
        _edge(program, "RUNS_PACKAGE", root)
        _edge(container, "RUNS_PROGRAM", program)
        w.finding(root, "f1")
        job = _run(_collector())
        (x,) = _exposures().values()
        assert (x.owner_kind, x.container_ref) == ("program", host_ref("container-web"))
        assert x.owner_ref == exposures.references([str(program.pk)])[str(program.pk)].ref
        assert _targets(x, exposures.OWNED_BY_EDGE) == [str(program.pk)]
        assert _targets(x, exposures.RUNS_IN_EDGE) == [str(container.pk)]
        assert "UNREFERENCEABLE_NODES" not in _codes(job, "warn")
        assert Entity.objects.get(pk=x.entity_id).name == f"f1 on {container.name}"

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-4")
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-1")
    def test_an_unreferenceable_container_degrades_to_none_and_is_counted_by_type(
        self, isolate_collector_registry: Any
    ) -> None:
        w = World()
        package = w.package("openssl")
        container = w.unkeyed_container("flow", w.image_with(package))
        finding = w.finding(package, "f1")
        (row,) = reach.reach_rows()
        assert (row["owner_kind"], row["container_id"]) == ("container", str(container.pk)), "the reach names it"
        job = _run(_collector())
        (x,) = _exposures().values()
        assert (x.owner_kind, x.owner_ref, x.container_ref) == ("none", "", "")
        assert x.component_ref == package_ref("openssl")
        assert _targets(x, exposures.RUNS_IN_EDGE) == [] and _targets(x, exposures.OWNED_BY_EDGE) == []
        assert _targets(x, exposures.EXPOSES_EDGE) == [str(finding.pk)], "the finding stays visible"
        (warning,) = [m for m in entries(job, "warn") if m.get("message_code") == "UNREFERENCEABLE_NODES"]
        assert C + "application_flow" in warning["message"]

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-4")
    def test_an_unreferenceable_component_keeps_the_row_with_component_ref_empty(
        self, isolate_collector_registry: Any
    ) -> None:
        w = World()
        carrier = _node(C + "application_flow", {"name": "carrier"})
        finding = _node(FINDING, {"source": "t", "source_key": "f1", "name": "f1", "status": "open"})
        create_edge(finding, w.vuln, CONCERNS)
        create_edge(carrier, finding, CARRIES)
        job = _run(_collector())
        (x,) = _exposures().values()
        assert (x.component_ref, x.owner_kind) == ("", "none")
        assert _targets(x, exposures.AFFECTS_EDGE) == []
        assert "UNREFERENCEABLE_NODES" in _codes(job, "warn")

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-4")
    def test_degraded_rows_of_one_finding_that_share_a_key_are_one_exposure_and_the_warning_says_so(
        self, isolate_collector_registry: Any
    ) -> None:
        w = World()
        package = w.package("shared")
        image = w.image_with(package)
        for name in ("flow-a", "flow-b"):
            w.unkeyed_container(name, image)
        w.finding(package, "f1")
        assert len(reach.reach_rows()) == 2, "two containers run the image: two reach rows"
        job = _run(_collector())
        assert len(_exposures()) == 1
        (warning,) = [m for m in entries(job, "warn") if m.get("message_code") == "DEGRADED_ROWS_MERGED"]
        assert C + "application_flow" in warning["message"]
        (row,) = open_exposure_rows()
        assert row["merged"] == 2 and row["container_id"] is None


class TestOpenAndClose:
    def _estate(self) -> tuple[World, Entity, Entity, Entity, Entity]:
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        a, b = w.container("a", image), w.container("b", image)
        finding = w.finding(package, "f1")
        return w, package, a, b, finding

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-3")
    def test_a_resolved_finding_closes_its_exposures_which_keep_key_and_edges(self, isolate_collector_registry: Any) -> None:
        _, _, _, _, finding = self._estate()
        collector = _collector()
        _run(collector)
        before = {k: (x.entity_id, _targets(x, exposures.RUNS_IN_EDGE)) for k, x in _exposures().items()}
        from tap_plugin.compliance_core.models import ComplianceFinding

        assert patch_node(ComplianceFinding.objects.get(entity=finding).entity_id, {"status": "resolved"}).success
        job = _run(collector)
        after = _exposures()
        assert {k: (x.entity_id, _targets(x, exposures.RUNS_IN_EDGE)) for k, x in after.items()} == before
        assert {x.status for x in after.values()} == {"closed"}
        assert "closed 2" in summary_of(job)

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-3")
    def test_a_container_that_stops_running_the_image_closes_only_its_exposure(self, isolate_collector_registry: Any) -> None:
        _, _, a, b, _ = self._estate()
        collector = _collector()
        _run(collector)
        edge = Edge.objects.get(edge_type="RUNS_IMAGE__computing_core", from_entity_id=b.pk)
        assert delete_edge_by_entity(edge.entity_id).success
        _run(collector)
        status = {k[2]: x.status for k, x in _exposures().items()}
        assert status == {host_ref("container-a"): "open", host_ref("container-b"): "closed"}

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-4")
    def test_a_returned_exposure_is_reopened_with_a_new_opened_at_and_no_second_node(
        self, isolate_collector_registry: Any
    ) -> None:
        _, _, _, _, finding = self._estate()
        from tap_plugin.compliance_core.models import ComplianceFinding

        finding_id = ComplianceFinding.objects.get(entity=finding).entity_id
        collector = _collector()
        _run(collector)
        first = {k: (x.entity_id, x.opened_at) for k, x in _exposures().items()}
        assert patch_node(finding_id, {"status": "resolved"}).success
        _run(collector)
        assert patch_node(finding_id, {"status": "open"}).success
        job = _run(collector)
        again = _exposures()
        assert {x.status for x in again.values()} == {"open"} and "reopened 2" in summary_of(job)
        assert {k: x.entity_id for k, x in again.items()} == {k: v[0] for k, v in first.items()}
        assert all(again[k].opened_at > first[k][1] for k in first)
        assert vdr.VdrExposure.objects.live().count() == 2


class TestClosesOnlyOnEvidence:
    """req-fedramp-20x-vdr-exposure-collector-6: closed is read as remediated, so an empty or failed read closes nothing."""

    def _opened(self) -> tuple[Collector, dict[Any, Any]]:
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        for n in ("a", "b"):
            w.container(n, image)
        w.finding(package, "f1")
        collector = _collector()
        _run(collector)
        return collector, {k: (x.status, Entity.objects.get(pk=x.entity_id).version) for k, x in _exposures().items()}

    def _unchanged(self, before: dict[Any, Any]) -> None:
        assert {k: (x.status, Entity.objects.get(pk=x.entity_id).version) for k, x in _exposures().items()} == before

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-6")
    def test_a_reach_stubbed_to_return_nothing_closes_nothing(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        collector, before = self._opened()
        monkeypatch.setattr(module, "reach_rows", lambda *a, **k: [])
        job = _run(collector, ok=False)
        assert "INCONSISTENT_READ" in _codes(job, "error")
        monkeypatch.undo()
        self._unchanged(before)

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-6")
    def test_an_open_finding_read_stubbed_to_return_nothing_closes_nothing_while_the_findings_are_open(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        collector, before = self._opened()
        real = module.execute_gryphon_raw

        def empty(query: str, inputs: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            if query == module.OPEN_LINKED_FINDINGS:
                return {"nodes": [], "edges": []}
            return real(query, inputs, **kwargs)

        monkeypatch.setattr(module, "execute_gryphon_raw", empty)
        _run(collector)
        monkeypatch.undo()
        self._unchanged(before)

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-6")
    def test_a_first_read_missing_one_row_that_the_second_read_has_closes_nothing(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        collector, before = self._opened()
        real = reach.reach_rows

        def flaky(inputs: dict[str, Any] | None = None, **kwargs: Any) -> list[dict[str, Any]]:
            rows = real(inputs, **kwargs)
            return rows if (inputs or {}).get("entity_id") else rows[:1]  # the unscoped read drops one row

        monkeypatch.setattr(module, "reach_rows", flaky)
        job = _run(collector, ok=False)
        assert "INCONSISTENT_READ" in _codes(job, "error")
        monkeypatch.undo()
        self._unchanged(before)

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-6")
    def test_a_read_that_raises_fails_the_run_and_submits_nothing(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        collector, before = self._opened()

        def boom(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
            raise RuntimeError("the read failed")

        monkeypatch.setattr(module, "reach_rows", boom)
        _run(collector, ok=False)
        monkeypatch.undo()
        self._unchanged(before)


class TestOpenExposureRows:
    def test_each_open_exposure_comes_with_its_key_and_its_reach_row(self, isolate_collector_registry: Any) -> None:
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        a = w.container("a", image)
        program = w.program("nginx")
        _edge(a, "RUNS_PROGRAM", program)
        w.container("b", image)
        finding = w.finding(package, "f1")
        _run(_collector())
        rows = open_exposure_rows()
        assert [r["container_ref"] for r in rows] == sorted([host_ref("container-a"), host_ref("container-b")])
        first = rows[0]
        assert first["finding_id"] == str(finding.pk) and first["in_reach"] is True and first["merged"] == 1
        assert first["container_id"] == str(a.pk) and first["component_id"] == str(package.pk)
        assert first["programs"] == [{"id": str(program.pk), "name": "nginx"}]
        assert first["opened_at"]
        key = exposures.evaluation_key(first, "algo")
        assert key == {**{f: first[f] for f in exposures.EXPOSURE_KEY_FIELDS}, "scheme": "algo"}
        assert [r["container_ref"] for r in open_exposure_rows(finding_id=str(finding.pk))] == [
            r["container_ref"] for r in rows
        ]

    def test_a_closed_exposure_is_not_listed_and_one_the_reach_dropped_is_flagged(self, isolate_collector_registry: Any) -> None:
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        w.container("a", image)
        b = w.container("b", image)
        w.finding(package, "f1")
        collector = _collector()
        _run(collector)
        edge = Edge.objects.get(edge_type="RUNS_IMAGE__computing_core", from_entity_id=b.pk)
        assert delete_edge_by_entity(edge.entity_id).success  # the collector has not run since
        rows = {r["container_ref"]: r for r in open_exposure_rows()}
        assert rows[host_ref("container-b")]["in_reach"] is False
        assert rows[host_ref("container-b")]["programs"] == []
        _run(collector)
        assert list({r["container_ref"] for r in open_exposure_rows()}) == [host_ref("container-a")]


class TestHostOwner:
    """SAV-1 (fedramp-20x-vdr-tap#68): a VM host owns an exposure with no container."""

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-3")
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-6")
    def test_a_host_owner_is_referenced_and_gets_its_edge(self, isolate_collector_registry: Any) -> None:
        w = World()
        package = w.package("openssl")
        vm = _node(C + "host", {"stable_id": "i-0a", "kind": "virtual_machine"}, dimensions={"tap.computing.host_type": "aws-ec2"})
        _edge(vm, "INSTALLS_PACKAGE", package)
        finding = w.finding(package, "f1")
        create_edge(finding, vm, reach.FOUND_ON_EDGE)
        job = _run(_collector())
        (x,) = _exposures().values()
        vm_ref = node_ref(C + "host", {HOST_TYPE: "aws-ec2", "stable_id": "i-0a"})
        assert (x.owner_kind, x.owner_ref, x.container_ref) == ("host", vm_ref, "")
        assert _targets(x, exposures.OWNED_BY_HOST_EDGE) == [str(vm.pk)]
        assert _targets(x, exposures.RUNS_IN_EDGE) == [] and _targets(x, exposures.OWNED_BY_EDGE) == []
        assert "UNREFERENCEABLE_NODES" not in _codes(job, "warn")
        assert Entity.objects.get(pk=x.entity_id).name == f"f1 on {vm.name}"
        (row,) = open_exposure_rows()
        assert (row["owner_kind"], row["host_id"], row["in_reach"]) == ("host", str(vm.pk), True)

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-6")
    def test_two_hosts_sharing_a_package_are_two_exposures_only_where_found(self, isolate_collector_registry: Any) -> None:
        w = World()
        package = w.package("openssl")
        vms = [
            _node(C + "host", {"stable_id": f"i-0{n}", "kind": "virtual_machine"}, dimensions={"tap.computing.host_type": "aws-ec2"})
            for n in "ab"
        ]
        for vm in vms:
            _edge(vm, "INSTALLS_PACKAGE", package)
        for n, vm in zip("12", vms, strict=True):
            create_edge(w.finding(package, f"f{n}"), vm, reach.FOUND_ON_EDGE)
        _run(_collector())
        got = sorted((x.finding_source_key, x.owner_kind) for x in vdr.VdrExposure.objects.live())
        assert got == [("f1", "host"), ("f2", "host")]
