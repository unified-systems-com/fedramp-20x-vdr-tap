"""Finding reach: which owner each open finding belongs to (`req-fedramp-20x-vdr-reach`).

Each test builds its own small graph through the service layer with computing_core's real types: containers (nodes that
run an image host), image hosts that install packages, programs with a root package, and the dependency closure.
"""

from __future__ import annotations

from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.computing_core.package_identity import DISTRO_PURL_TYPES, NO_DISTRO
from tap_plugin.fedramp_20x_vdr.searches import reach
from tap_plugin.fedramp_20x_vdr.searches.reach import reach_rows, vdr_reach

from tap_grid.models import Entity, Search
from tap_grid.search import execute_search
from tap_grid.services import create_edge, create_node, delete_node

FINDING = "compliance_core__compliance_finding"
VULN = "compliance_core__compliance_vulnerability"
CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"
CARRIES = "CARRIES_COMPLIANCE_FINDING__compliance_core"
C = "computing_core__"
#: The distribution each test distribution package comes from: test data, an os-release ID per type. Which types
#: name a distribution is package_identity's rule, imported, not restated here.
TEST_DISTROS = {"apk": "alpine", "rpm": "amzn"}

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


def _node(type_slug: str, payload: dict[str, Any], dimensions: dict[str, str] | None = None) -> Entity:
    made = create_node(type_slug, payload, dimensions=dimensions)
    assert made.success, made.errors
    return Entity.objects.get(pk=made.entity_id)


def _edge(src: Entity, name: str, dst: Entity) -> None:
    create_edge(src, dst, f"{name}__computing_core")


class World:
    """A small estate, built on demand."""

    def __init__(self) -> None:
        self.vuln = _node(VULN, {"vuln_id": "CVE-2026-1", "title": "t"})
        self.n = 0

    def package(self, name: str, ecosystem: str = "pypi") -> Entity:
        distro = TEST_DISTROS[ecosystem] if ecosystem in DISTRO_PURL_TYPES else NO_DISTRO
        return _node(C + "package", {"ecosystem": ecosystem, "distro": distro, "name": name, "version": "1.0"})

    def program(self, name: str, runs_on: str | None = None, entry: str = "") -> Entity:
        """A program. ``runs_on`` is the reference of the node that runs it (computing_core's program key); by default
        a stand-in host reference unique to this program, since reach follows RUNS_PROGRAM edges, not ``runs_on``."""
        self.n += 1
        if runs_on is None:
            from tap_plugin.computing_core.references import runner_ref

            runs_on = runner_ref(C + "host", {"dimension:tap.computing.host_type": "assert", "stable_id": f"runner-{self.n}"})
        return _node(C + "program", {"program_name": name, "runs_on": runs_on, "path": f"/usr/bin/{name}", "entry": entry})

    def image_host(self, name: str) -> Entity:
        return _node(
            C + "host",
            {"stable_id": f"image-{name}", "kind": "container"},
            dimensions={"tap.computing.host_type": "assert"},
        )

    def container(self, name: str, host: Entity) -> Entity:
        container = _node(
            C + "host",
            {"stable_id": f"container-{name}", "kind": "container"},
            dimensions={"tap.computing.host_type": "assert"},
        )
        _edge(container, "RUNS_IMAGE", host)
        return container

    def finding(self, component: Entity, key: str | None = None, *, status: str = "open", linked: bool = True) -> Entity:
        key = key or f"f-{component.name}"
        finding = _node(FINDING, {"source": "t", "source_key": key, "name": key, "status": status})
        if linked:
            create_edge(finding, self.vuln, CONCERNS)
        create_edge(component, finding, CARRIES)
        return finding


def _by(rows: list[dict[str, Any]], finding: Entity) -> list[dict[str, Any]]:
    return [r for r in rows if r["finding_id"] == str(finding.pk)]


class TestOwnership:
    @pytest.mark.spec("req-fedramp-20x-vdr-reach-2")
    def test_a_program_owns_its_root_and_the_closure_in_the_container_that_runs_it(self) -> None:
        w = World()
        root, dep, deeper = w.package("tap"), w.package("django"), w.package("asgiref")
        _edge(root, "REQUIRES_PACKAGE", dep)
        _edge(dep, "REQUIRES_PACKAGE", deeper)
        program = w.program("tap-web")
        _edge(program, "RUNS_PACKAGE", root)
        host = w.image_host("web")
        for package in (root, dep, deeper):
            _edge(host, "INSTALLS_PACKAGE", package)
        container = w.container("web", host)
        _edge(container, "RUNS_PROGRAM", program)
        findings = {p.name: w.finding(p) for p in (root, dep, deeper)}
        rows = reach_rows()
        for package in (root, dep, deeper):
            (row,) = _by(rows, findings[package.name])
            assert (row["owner_kind"], row["owner_id"], row["container_id"]) == ("program", str(program.pk), str(container.pk))
            assert row["programs"] == [{"id": str(program.pk), "name": "tap-web"}]

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-2")
    def test_a_program_with_two_roots_owns_both_closures(self) -> None:
        w = World()
        a, b, dep_a, dep_b = w.package("a"), w.package("b"), w.package("dep-a"), w.package("dep-b")
        _edge(a, "REQUIRES_PACKAGE", dep_a)
        _edge(b, "REQUIRES_PACKAGE", dep_b)
        program = w.program("app")
        _edge(program, "RUNS_PACKAGE", a)
        _edge(program, "RUNS_PACKAGE", b)
        host = w.image_host("x")
        for package in (a, b, dep_a, dep_b):
            _edge(host, "INSTALLS_PACKAGE", package)
        _edge(w.container("x", host), "RUNS_PROGRAM", program)
        findings = [w.finding(p) for p in (dep_a, dep_b)]
        rows = reach_rows()
        assert [(_by(rows, f)[0]["owner_kind"]) for f in findings] == ["program", "program"]

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-2")
    def test_a_program_that_another_container_runs_does_not_claim_the_package_here(self) -> None:
        """A package node is shared by every host that installs it, so ownership is decided per container."""
        w = World()
        root, dep = w.package("tap"), w.package("django")
        _edge(root, "REQUIRES_PACKAGE", dep)
        program = w.program("tap-web")
        _edge(program, "RUNS_PACKAGE", root)
        host_a, host_b = w.image_host("a"), w.image_host("b")
        for host in (host_a, host_b):
            _edge(host, "INSTALLS_PACKAGE", dep)
        container_a, container_b = w.container("a", host_a), w.container("b", host_b)
        _edge(container_a, "RUNS_PROGRAM", program)  # only A runs it
        finding = w.finding(dep)
        rows = {r["container_id"]: r for r in _by(reach_rows(), finding)}
        assert rows[str(container_a.pk)]["owner_kind"] == "program"
        assert rows[str(container_b.pk)]["owner_kind"] == "container"
        assert rows[str(container_b.pk)]["owner_id"] == str(container_b.pk)

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-1")
    @pytest.mark.spec("req-fedramp-20x-vdr-reach-15")
    def test_one_program_in_two_containers_is_two_rows_and_the_container_makes_them_unique(self) -> None:
        w = World()
        root, dep = w.package("tap"), w.package("django")
        _edge(root, "REQUIRES_PACKAGE", dep)
        program = w.program("tap-web")
        _edge(program, "RUNS_PACKAGE", root)
        hosts = [w.image_host(n) for n in ("a", "b")]
        containers = [w.container(n, h) for n, h in zip("ab", hosts, strict=True)]
        for host, container in zip(hosts, containers, strict=True):
            _edge(host, "INSTALLS_PACKAGE", dep)
            _edge(container, "RUNS_PROGRAM", program)
        finding = w.finding(dep)
        rows = _by(reach_rows(), finding)
        assert len(rows) == 2
        assert {(r["owner_id"], r["container_id"]) for r in rows} == {(str(program.pk), str(c.pk)) for c in containers}
        assert all(r["container"] for r in rows)

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-1")
    def test_a_package_owned_by_two_programs_is_two_rows(self) -> None:
        w = World()
        shared = w.package("shared")
        programs = [w.program("one"), w.program("two")]
        host = w.image_host("x")
        _edge(host, "INSTALLS_PACKAGE", shared)
        container = w.container("x", host)
        for program in programs:
            _edge(program, "RUNS_PACKAGE", shared)
            _edge(container, "RUNS_PROGRAM", program)
        finding = w.finding(shared)
        rows = _by(reach_rows(), finding)
        assert sorted(r["owner_id"] for r in rows) == sorted(str(p.pk) for p in programs)
        assert {r["owner_kind"] for r in rows} == {"program"}

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-3")
    def test_a_package_outside_every_closure_belongs_to_the_container_with_its_programs(self) -> None:
        w = World()
        root, system = w.package("tap"), w.package("glibc", "apk")
        program, gunicorn = w.program("tap-web"), w.program("gunicorn")
        _edge(program, "RUNS_PACKAGE", root)
        host = w.image_host("web")
        _edge(host, "INSTALLS_PACKAGE", root)
        _edge(host, "INSTALLS_PACKAGE", system)
        container = w.container("web", host)
        _edge(container, "RUNS_PROGRAM", gunicorn)
        _edge(gunicorn, "RUNS_PROGRAM", program)  # followed program to program
        finding = w.finding(system)
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["owner_id"], row["container_id"]) == ("container", str(container.pk), str(container.pk))
        assert {p["id"] for p in row["programs"]} == {str(program.pk), str(gunicorn.pk)}

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-4")
    def test_a_package_with_no_program_edge_is_never_dropped_or_treated_as_not_in_use(self) -> None:
        w = World()
        system = w.package("libfoo", "apk")
        host = w.image_host("web")
        _edge(host, "INSTALLS_PACKAGE", system)
        container = w.container("web", host)
        finding = w.finding(system)
        (row,) = _by(reach_rows(), finding)
        assert row["owner_kind"] == "container" and row["container_id"] == str(container.pk)
        assert row["programs"] == []  # a container that runs nothing the grid knows: the method reads that as high

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-5")
    def test_programs_an_operating_system_holds_are_not_the_containers(self) -> None:
        w = World()
        system = w.package("libfoo", "apk")
        host = w.image_host("web")
        _edge(host, "INSTALLS_PACKAGE", system)
        container = w.container("web", host)
        app, init = w.program("tap-web"), w.program("init")
        _edge(container, "RUNS_PROGRAM", app)
        wolfi = _node(C + "operating_system", {"os_id": "wolfi", "version_id": "1", "build_id": "sha256:" + "a" * 64, "rolling": True})
        _edge(wolfi, "RUNS_PROGRAM", init)  # the OS holds init
        finding = w.finding(system)
        (row,) = _by(reach_rows(), finding)
        assert [p["id"] for p in row["programs"]] == [str(app.pk)]
        assert str(init.pk) not in {p["id"] for p in row["programs"]}

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-6")
    def test_a_library_finding_follows_its_loaders_into_their_containers(self) -> None:
        w = World()
        library = _node(C + "library", {"ecosystem": "generic", "name": "libssl", "version": "3", "language": "c", "source_kind": "self-built", "path": "/lib/libssl.so"})
        loaders = [w.program("one"), w.program("two")]
        host = w.image_host("web")
        container = w.container("web", host)
        for program in loaders:
            _edge(program, "LOADS_LIBRARY", library)
            _edge(container, "RUNS_PROGRAM", program)
        finding = w.finding(library, "f-lib")
        rows = _by(reach_rows(), finding)
        assert sorted(r["owner_id"] for r in rows) == sorted(str(p.pk) for p in loaders)
        assert {r["container_id"] for r in rows} == {str(container.pk)}

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-6")
    def test_a_library_nobody_loads_yields_one_row_with_no_owner(self) -> None:
        w = World()
        library = _node(C + "library", {"ecosystem": "generic", "name": "libx", "version": "1", "language": "c", "source_kind": "self-built", "path": "/lib/libx.so"})
        finding = w.finding(library, "f-orphan")
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["owner_id"], row["container_id"], row["programs"]) == ("none", None, None, [])

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-4")
    def test_a_finding_nothing_carries_or_no_container_installs_still_has_a_row(self) -> None:
        w = World()
        loose = w.package("loose")  # installed by no host
        carried = w.finding(loose)
        bare = _node(FINDING, {"source": "t", "source_key": "bare", "name": "bare", "status": "open"})
        create_edge(bare, w.vuln, CONCERNS)
        rows = reach_rows()
        assert _by(rows, carried)[0]["owner_kind"] == "none"
        assert _by(rows, bare)[0]["owner_kind"] == "none"

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-7")
    def test_every_row_carries_the_programs_list_and_json_safe_values(self) -> None:
        import json

        w = World()
        pkg = w.package("tap")
        program = w.program("p")
        _edge(program, "RUNS_PACKAGE", pkg)
        host = w.image_host("x")
        _edge(host, "INSTALLS_PACKAGE", pkg)
        _edge(w.container("x", host), "RUNS_PROGRAM", program)
        w.finding(pkg)
        rows = reach_rows()
        assert all(set(r) >= {"programs", "container_id", "container", "owner_kind", "component_id"} for r in rows)
        json.dumps(rows)


class TestScope:
    @pytest.mark.spec("req-fedramp-20x-vdr-reach-9")
    def test_a_resolved_or_unlinked_finding_yields_no_row(self) -> None:
        w = World()
        pkg = w.package("tap")
        host = w.image_host("x")
        _edge(host, "INSTALLS_PACKAGE", pkg)
        w.container("x", host)
        w.finding(pkg, "open")
        w.finding(pkg, "closed", status="resolved")
        w.finding(pkg, "unlinked", linked=False)
        assert {r["finding_id"] for r in reach_rows()} == {str(Entity.objects.get(name="open").pk)}

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-12")
    def test_a_tombstoned_node_contributes_nothing(self) -> None:
        w = World()
        root, dep = w.package("tap"), w.package("django")
        _edge(root, "REQUIRES_PACKAGE", dep)
        program = w.program("tap-web")
        _edge(program, "RUNS_PACKAGE", root)
        host = w.image_host("x")
        _edge(host, "INSTALLS_PACKAGE", dep)
        container = w.container("x", host)
        _edge(container, "RUNS_PROGRAM", program)
        finding = w.finding(dep)
        assert _by(reach_rows(), finding)[0]["owner_kind"] == "program"
        assert delete_node(program.pk).success
        assert _by(reach_rows(), finding)[0]["owner_kind"] == "container"

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-11")
    def test_nothing_is_stored(self) -> None:
        w = World()
        pkg = w.package("tap")
        w.finding(pkg)
        before = (Entity.objects.count(), Entity.objects.filter(deleted_at__isnull=False).count())
        reach_rows()
        assert (Entity.objects.count(), Entity.objects.filter(deleted_at__isnull=False).count()) == before

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-10")
    def test_the_base_reads_no_profile_and_ships_no_profile_vocabulary(self) -> None:
        from pathlib import Path

        source = Path(reach.__file__).read_text().lower()
        for word in ("asset.cr", "asset.ir", "asset.ar", "archetype", "stamp"):
            assert word not in source.replace("no stamp", "")

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-13")
    def test_it_is_importable_and_registered_and_runs_through_the_search_service(self) -> None:
        from tap_grid.registry import get_search_runner

        assert get_search_runner("tap_plugin.fedramp_20x_vdr.searches.reach:vdr-reach") is vdr_reach
        w = World()
        pkg = w.package("tap")
        w.finding(pkg)
        search = Search(
            search_type="module",
            root="node",
            name="vdr-reach",
            definition={"runner_key": "tap_plugin.fedramp_20x_vdr.searches.reach:vdr-reach"},
            input_schema={"type": "object", "properties": {"max_results": {"type": "integer", "default": 10}}},
        )
        envelope = execute_search(search, {})
        assert envelope["nodes"] == [] and envelope["edges"] == [] and len(envelope["rows"]) == 1

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-14")
    def test_the_manifest_depends_on_computing_core(self) -> None:
        from pathlib import Path

        package = Path(reach.__file__).parents[1]
        manifest = (package / "tap-plugin.toml").read_text()
        assert 'slug = "computing_core"' in manifest and "v0.10.2" in manifest and "v0.13.0" in manifest
        # 0.15.0 keys package, and 0.16.0 source_package, by distro; 0.16.4 exports the operating system version unknown.
        # 0.17.0 is computing_core's release on tap 0.10, and the plugin requires tap 0.10 (tap#1760).
        assert 'requires_tap = ">=0.10.0-rc.1"' in manifest
        assert 'min_version = "0.17.0"' in manifest
        assert '"computing-core-tap>=0.17.0,<0.18"' in (package.parents[1] / "pyproject.toml").read_text()
        # The reach reads compliance_core's found-on edge, first shipped in 0.9.4 (req-fedramp-20x-vdr-reach-16); the
        # report reads the finding status `withdrawn` and `withdrawal_reason`, first shipped in 0.9.6 (-mapping-16); the
        # source exposure reads the VEX statement's `binary_packages`, first shipped in 0.9.9 (-exposure-8). 0.10.0 is
        # compliance_core's release on tap 0.10.
        assert 'slug = "compliance_core", min_version = "0.10.0"' in manifest
        assert '"compliance-core-tap>=0.10.0,<0.11"' in (package.parents[1] / "pyproject.toml").read_text()

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-12")
    @pytest.mark.parametrize(
        ("bad", "match"),
        [({"entity_id": 7}, "entity_id"), ({"entity_id": ""}, "entity_id"), ({"max_results": 0}, "max_results"), ({"max_results": 5001}, "max_results"), ({"max_results": True}, "max_results")],
    )
    def test_a_bad_input_is_refused_naming_it(self, bad: dict[str, Any], match: str) -> None:
        with pytest.raises(ValueError, match=match):
            reach_rows(bad)

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-1")
    def test_entity_id_limits_the_rows_and_the_library_function_returns_everything_by_default(self) -> None:
        w = World()
        a, b = w.package("a"), w.package("b")
        fa, _fb = w.finding(a), w.finding(b)
        assert {r["finding_id"] for r in reach_rows({"entity_id": str(fa.pk)})} == {str(fa.pk)}
        assert len(reach_rows()) == 2
        assert len(reach_rows({"max_results": 1})) == 1

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-11")
    def test_the_runner_says_how_many_rows_it_left_out(self) -> None:
        w = World()
        for name in ("a", "b", "c"):
            w.finding(w.package(name))
        out = vdr_reach(Search(), {"max_results": 1}, db_alias="default")
        assert len(out["rows"]) == 1 and out["info"] == {"row_count": 1, "total_rows": 3}
        assert out["warnings"]["rows_omitted"] == ["2 of 3 rows were left out; max_results is 1"]
        full = vdr_reach(Search(), {}, db_alias="default")
        assert len(full["rows"]) == 3 and full["warnings"] == {}

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-1")
    def test_two_components_with_one_name_are_two_rows(self) -> None:
        w = World()
        one = _node(C + "package", {"ecosystem": "pypi", "distro": NO_DISTRO, "name": "dup", "version": "1.0"})
        two = _node(C + "package", {"ecosystem": "pypi", "distro": NO_DISTRO, "name": "dup", "version": "2.0"})
        finding = w.finding(one, "f-dup")
        create_edge(two, finding, CARRIES)
        rows = _by(reach_rows(), finding)
        assert sorted(r["component_id"] for r in rows) == sorted([str(one.pk), str(two.pk)])


FOUND_ON = reach.FOUND_ON_EDGE


def _vm(name: str) -> Entity:
    """A VM host as a scanner writes it: an aws-ec2 computing_core host that no container runs as an image."""
    return _node(C + "host", {"stable_id": f"i-{name}", "kind": "virtual_machine"}, dimensions={"tap.computing.host_type": "aws-ec2"})


def _found_on(finding: Entity, target: Entity) -> None:
    create_edge(finding, target, FOUND_ON)


class TestFoundOn:
    """SAV-1 (fedramp-20x-vdr-tap#68): where a finding was found decides its host; a VM host owns with no container."""

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-16")
    def test_v1_a_shared_package_yields_one_row_on_the_host_the_finding_was_found_on(self) -> None:
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        host_a, host_b = _vm("host-a"), _vm("host-b")
        for host in (host_a, host_b):
            _edge(host, "INSTALLS_PACKAGE", openssl)
        f1 = w.finding(openssl, "F-1")
        _found_on(f1, host_a)
        (row,) = _by(reach_rows(), f1)
        assert (row["owner_kind"], row["owner_id"], row["host_id"], row["container_id"]) == (
            "host", str(host_a.pk), str(host_a.pk), None
        )

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-16")
    def test_v2_a_second_finding_on_the_other_host_is_one_more_row_never_four(self) -> None:
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        host_a, host_b = _vm("host-a"), _vm("host-b")
        for host in (host_a, host_b):
            _edge(host, "INSTALLS_PACKAGE", openssl)
        f1, f2 = w.finding(openssl, "F-1"), w.finding(openssl, "F-2")
        _found_on(f1, host_a)
        _found_on(f2, host_b)
        rows = reach_rows()
        assert len(rows) == 2
        assert [r["owner_id"] for r in _by(rows, f1)] == [str(host_a.pk)]
        assert [r["owner_id"] for r in _by(rows, f2)] == [str(host_b.pk)]

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-17")
    def test_v3_with_no_programs_and_no_containers_every_finding_reaches_its_host(self) -> None:
        w = World()
        hosts = [_vm(f"h{i}") for i in range(3)]
        findings = []
        for i, host in enumerate(hosts):
            package = w.package(f"pkg-{i}", "rpm")
            _edge(host, "INSTALLS_PACKAGE", package)
            finding = w.finding(package, f"F-{i}")
            _found_on(finding, host)
            findings.append(finding)
        rows = reach_rows()
        assert {r["owner_kind"] for r in rows} == {"host"}
        assert all(_by(rows, f) for f in findings)

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-16")
    def test_v4_the_row_count_equals_the_finding_count_never_a_multiple(self) -> None:
        w = World()
        shared = w.package("glibc", "rpm")
        hosts = [_vm(f"h{i}") for i in range(4)]
        for host in hosts:
            _edge(host, "INSTALLS_PACKAGE", shared)
        findings = [w.finding(shared, f"F-{i}") for i in range(4)]
        for finding, host in zip(findings, hosts, strict=True):
            _found_on(finding, host)
        assert len(reach_rows()) == len(findings)

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-16")
    def test_a_vm_finding_is_never_credited_to_unrelated_containers(self) -> None:
        """The cross-crediting defect: an image some container runs installs the same package node."""
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        vm = _vm("host-a")
        image = w.image_host("web")
        for host in (vm, image):
            _edge(host, "INSTALLS_PACKAGE", openssl)
        w.container("web", image)
        finding = w.finding(openssl, "F-1")
        _found_on(finding, vm)
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["owner_id"], row["container_id"]) == ("host", str(vm.pk), None)

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-17")
    def test_a_found_on_image_host_is_owned_by_the_containers_that_run_it(self) -> None:
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        image = w.image_host("web")
        _edge(image, "INSTALLS_PACKAGE", openssl)
        container = w.container("web", image)
        finding = w.finding(openssl, "F-1")
        _found_on(finding, image)
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["owner_id"], row["host_id"]) == ("container", str(container.pk), str(image.pk))

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-17")
    def test_a_program_the_host_runs_refines_the_owner(self) -> None:
        w = World()
        root, dep = w.package("tap"), w.package("django")
        _edge(root, "REQUIRES_PACKAGE", dep)
        program = w.program("tap-web")
        _edge(program, "RUNS_PACKAGE", root)
        vm = _vm("host-a")
        _edge(vm, "INSTALLS_PACKAGE", dep)
        _edge(vm, "RUNS_PROGRAM", program)
        finding = w.finding(dep, "F-1")
        _found_on(finding, vm)
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["owner_id"], row["host_id"], row["container_id"]) == (
            "program", str(program.pk), str(vm.pk), None
        )

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-16")
    def test_a_found_on_host_owns_the_finding_even_when_the_grid_holds_no_install_edge(self) -> None:
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        vm = _vm("host-a")
        finding = w.finding(openssl, "F-1")
        _found_on(finding, vm)
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["owner_id"]) == ("host", str(vm.pk))

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-16")
    def test_a_found_on_finding_with_no_carrier_is_owned_by_its_host_with_no_component(self) -> None:
        w = World()
        vm = _vm("host-a")
        finding = _node(FINDING, {"source": "t", "source_key": "F-1", "name": "F-1", "status": "open"})
        create_edge(finding, w.vuln, CONCERNS)
        _found_on(finding, vm)
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["owner_id"], row["component_id"]) == ("host", str(vm.pk), None)

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-16")
    def test_a_found_on_target_that_is_not_a_host_is_an_ownerless_row_naming_it(self) -> None:
        """Q14 (2026-12-10): any target is where the finding is; a non-host target is named, never fanned out."""
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        other = w.package("not-a-host")  # any node type that is not a computing_core host
        _edge(_vm("host-a"), "INSTALLS_PACKAGE", openssl)
        finding = w.finding(openssl, "F-1")
        _found_on(finding, other)
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["owner_id"], row["found_on_id"]) == ("none", None, str(other.pk))

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-3")
    def test_with_no_found_on_edge_a_finding_fans_out_to_every_installing_host_vm_hosts_own(self) -> None:
        """Q11a: a Grype finding has no host, so every host that installs the package gets a row."""
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        vm = _vm("host-a")
        image = w.image_host("web")
        for host in (vm, image):
            _edge(host, "INSTALLS_PACKAGE", openssl)
        container = w.container("web", image)
        finding = w.finding(openssl, "F-1")
        got = sorted((r["owner_kind"], r["owner_id"]) for r in _by(reach_rows(), finding))
        assert got == sorted([("host", str(vm.pk)), ("container", str(container.pk))])


class TestImageIndex:
    """A runtime reports the index it pulled; a scanner reports the platform image it analysed (ANCHORE-2)."""

    @staticmethod
    def _indexed(w: World, name: str, platforms: int = 1) -> tuple[Entity, list[Entity], Entity]:
        """An index host listing ``platforms`` platform image hosts, and one container that runs the index."""
        index = w.image_host(f"{name}-index")
        images = [w.image_host(f"{name}-platform-{i}") for i in range(platforms)]
        for image in images:
            _edge(index, "INDEXES_PLATFORM_IMAGE", image)
        return index, images, w.container(name, index)

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-19")
    def test_a_finding_found_on_a_platform_image_reaches_the_container_that_runs_its_index(self) -> None:
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        _index, (platform,), container = self._indexed(w, "web")
        _edge(platform, "INSTALLS_PACKAGE", openssl)
        finding = w.finding(openssl, "F-1")
        _found_on(finding, platform)
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["owner_id"], row["container_id"], row["host_id"]) == (
            "container", str(container.pk), str(container.pk), str(platform.pk)
        )

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-19")
    def test_the_install_fan_out_reaches_the_container_through_the_index_with_no_found_on_edge(self) -> None:
        w = World()
        root, dep = w.package("tap"), w.package("django")
        _edge(root, "REQUIRES_PACKAGE", dep)
        program = w.program("tap-web")
        _edge(program, "RUNS_PACKAGE", root)
        _index, (platform,), container = self._indexed(w, "web")
        _edge(platform, "INSTALLS_PACKAGE", dep)
        _edge(container, "RUNS_PROGRAM", program)
        finding = w.finding(dep, "F-1")
        (row,) = _by(reach_rows(), finding)
        # The container's program still refines the owner: everything after the container is as it was.
        assert (row["owner_kind"], row["owner_id"], row["container_id"], row["host_id"]) == (
            "program", str(program.pk), str(container.pk), str(platform.pk)
        )

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-19")
    def test_each_platform_of_one_index_reaches_the_container(self) -> None:
        w = World()
        _index, platforms, container = self._indexed(w, "web", platforms=2)
        findings = []
        for i, platform in enumerate(platforms):
            package = w.package(f"pkg-{i}", "rpm")
            _edge(platform, "INSTALLS_PACKAGE", package)
            finding = w.finding(package, f"F-{i}")
            _found_on(finding, platform)
            findings.append(finding)
        rows = reach_rows()
        for finding, platform in zip(findings, platforms, strict=True):
            (row,) = _by(rows, finding)
            assert (row["owner_id"], row["host_id"]) == (str(container.pk), str(platform.pk))

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-19")
    def test_a_platform_image_no_index_lists_keeps_the_host_itself(self) -> None:
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        _index, _listed, _container = self._indexed(w, "web")
        alone = w.image_host("alone")
        _edge(alone, "INSTALLS_PACKAGE", openssl)
        finding = w.finding(openssl, "F-1")
        _found_on(finding, alone)
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["owner_id"], row["container_id"]) == ("host", str(alone.pk), None)

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-19")
    def test_an_index_that_lists_an_index_is_followed_and_a_cycle_ends(self) -> None:
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        outer, (inner,), container = self._indexed(w, "web")
        platform = w.image_host("leaf")
        _edge(inner, "INDEXES_PLATFORM_IMAGE", platform)
        _edge(platform, "INDEXES_PLATFORM_IMAGE", outer)  # bad data: the walk must still end
        _edge(platform, "INSTALLS_PACKAGE", openssl)
        finding = w.finding(openssl, "F-1")
        _found_on(finding, platform)
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_id"], row["host_id"]) == (str(container.pk), str(platform.pk))


class TestNoOwnerReason:
    """SAV-6 (stackarmor-vdr-tap#66) and SAV-4's V2 (fedramp-20x-vdr-tap#71): a no-owner row says why (atc2 Q-r6a)."""

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-18")
    def test_an_owned_row_has_no_reason(self) -> None:
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        _edge(_vm("host-a"), "INSTALLS_PACKAGE", openssl)
        finding = w.finding(openssl, "F-1")
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["no_owner_reason"]) == ("host", None)

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-18")
    def test_a_package_no_host_installs_reads_no_host_record(self) -> None:
        w = World()
        finding = w.finding(w.package("loose"), "F-1")
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["no_owner_reason"]) == ("none", "no_host_record")

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-18")
    def test_a_library_no_program_loads_reads_no_host_record(self) -> None:
        w = World()
        library = _node(C + "library", {"ecosystem": "generic", "name": "libx", "version": "1", "language": "c",
                                        "source_kind": "self-built", "path": "/lib/libx.so"})  # fmt: skip
        finding = w.finding(library, "F-1")
        (row,) = _by(reach_rows(), finding)
        assert row["no_owner_reason"] == "no_host_record"

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-18")
    def test_v1_a_finding_a_scanner_host_record_carries_reads_carrier_not_followed(self) -> None:
        """A scanner host with no software list carries the finding itself; with no found-on edge, reach can't follow it."""
        w = World()
        scanner_host = _vm("qualys-host-record")  # any carrier that is neither a package nor a library
        finding = w.finding(scanner_host, "F-3")
        (row,) = _by(reach_rows(), finding)
        assert (row["owner_kind"], row["no_owner_reason"]) == ("none", "carrier_not_followed")

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-18")
    def test_a_finding_nothing_carries_reads_no_carrier(self) -> None:
        w = World()
        bare = _node(FINDING, {"source": "t", "source_key": "bare", "name": "bare", "status": "open"})
        create_edge(bare, w.vuln, CONCERNS)
        (row,) = _by(reach_rows(), bare)
        assert row["no_owner_reason"] == "no_carrier"

    @pytest.mark.spec("req-fedramp-20x-vdr-reach-18")
    def test_a_found_on_target_that_is_not_a_host_reads_found_on_not_a_host(self) -> None:
        w = World()
        openssl = w.package("openssl-libs", "rpm")
        finding = w.finding(openssl, "F-1")
        _found_on(finding, w.package("not-a-host"))
        (row,) = _by(reach_rows(), finding)
        assert row["no_owner_reason"] == "found_on_not_a_host"
