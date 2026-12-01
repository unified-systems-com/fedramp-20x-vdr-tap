"""Bounded batches, one GRIFT document each, for vdr_exposures and vdr_max (`req-fedramp-20x-vdr-chunked-write`).

Core holds an advisory lock per natural key a batch writes until the batch commits, so one batch per run fails once a
grid is big enough. The pure half checks the packing; the end-to-end half runs each collector with a small bound.
"""

from __future__ import annotations

from typing import Any

import pytest
from tap_cares.run_context import CollectionContext
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr
from tap_plugin.fedramp_20x_vdr import chunking
from tap_plugin.fedramp_20x_vdr.collectors.vdr_exposures import collector as exposures_module
from tap_plugin.fedramp_20x_vdr.collectors.vdr_max import collector as max_module
from tap_plugin.fedramp_20x_vdr.tests._report import summary_of
from tap_plugin.fedramp_20x_vdr.tests.grid import exposure, finding

from tap_grid.models import Batch
from tap_grid.services import patch_node

from .test_vdr_exposures import World, _collector
from .test_vdr_exposures import _run as run_exposures
from .test_vdr_exposures import isolate_collector_registry as isolate_collector_registry  # noqa: F401 - fixture
from .test_vdr_max_collector import _evaluations, _register
from .test_vdr_max_collector import _run as run_max


def _group(n: int, edges: int) -> chunking.Group:
    ref = f"n-{n}"
    return (
        [{"entity": {"ref": ref}, "node": {"k": n}}],
        [{"entity": {"ref": f"e-{n}-{i}"}, "edge": {"from_ref": ref}} for i in range(edges)],
    )


class TestPacking:
    @pytest.mark.spec("req-fedramp-20x-vdr-chunked-write-1")
    def test_a_run_inside_the_bound_is_one_chunk(self) -> None:
        assert len(chunking.pack([_group(1, 3), _group(2, 3)])) == 1

    @pytest.mark.spec("req-fedramp-20x-vdr-chunked-write-1")
    def test_chunks_stay_inside_the_bound_keep_order_and_never_split_a_group(self) -> None:
        groups = [_group(n, n % 3) for n in range(9)]  # 1 to 3 rows each
        chunks = chunking.pack(groups, max_rows=4)
        assert [g for chunk in chunks for g in chunk] == groups  # every group once, in order
        for chunk in chunks:
            assert sum(chunking.rows(g) for g in chunk) <= 4
            refs = {node["entity"]["ref"] for g in chunk for node in g[0]}
            assert {edge["edge"]["from_ref"] for g in chunk for edge in g[1]} <= refs  # refs are the chunk's own

    @pytest.mark.spec("req-fedramp-20x-vdr-chunked-write-1")
    def test_a_group_bigger_than_the_bound_is_a_chunk_alone(self) -> None:
        chunks = chunking.pack([_group(1, 0), _group(2, 9), _group(3, 0)], max_rows=4)
        assert [len(chunk) for chunk in chunks] == [1, 1, 1]
        assert chunking.rows(chunks[1][0]) == 10


pytestmark_db = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


def _batches(source: str) -> int:
    return Batch.objects.filter(source=source).count()


@pytestmark_db
class TestExposuresWriteInParts:
    @staticmethod
    def _world(n: int) -> World:
        w = World()
        package = w.package("openssl")
        w.container("a", w.image_with(package))
        for i in range(n):
            w.finding(package, f"f{i}")
        return w

    @pytest.mark.spec("req-fedramp-20x-vdr-chunked-write-2")
    def test_a_chunked_run_lands_every_exposure_in_several_batches(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch  # noqa: F811
    ) -> None:
        self._world(3)
        monkeypatch.setattr(chunking, "CHUNK_ROWS", 1, raising=False)  # every exposure alone
        collector = _collector()
        job = run_exposures(collector)
        assert _batches(exposures_module.BATCH_SOURCE) == 3
        assert len(vdr.VdrExposure.objects.live().filter(status="open")) == 3
        assert "in 3 batch(es)" in summary_of(job)
        assert "No changes" in summary_of(run_exposures(collector))

    @pytest.mark.spec("req-fedramp-20x-vdr-chunked-write-3")
    def test_closes_are_written_after_new_exposures(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch  # noqa: F811
    ) -> None:
        w = World()
        package = w.package("openssl")
        w.container("a", w.image_with(package))
        gone = w.finding(package, "gone")
        collector = _collector()
        run_exposures(collector)
        patch_node(gone.pk, {"status": "resolved"})
        w.finding(package, "new1")
        w.finding(package, "new2")
        monkeypatch.setattr(chunking, "CHUNK_ROWS", 1)
        sent: list[str] = []
        original = CollectionContext.submit_grift

        def spy(self: Any, document: Any, **kwargs: Any) -> Any:
            sent.extend(n["node"]["status"] for b in document["batches"] for n in b["nodes"])
            return original(self, document, **kwargs)

        monkeypatch.setattr(CollectionContext, "submit_grift", spy)
        run_exposures(collector)
        assert sent == ["open", "open", "closed"]  # a failure part-way leaves an exposure open, never one closed early

    @pytest.mark.spec("req-fedramp-20x-vdr-chunked-write-3")
    def test_with_room_to_spare_the_close_still_gets_its_own_document(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch  # noqa: F811
    ) -> None:
        w = World()
        package = w.package("openssl")
        w.container("a", w.image_with(package))
        gone = w.finding(package, "gone")
        collector = _collector()
        run_exposures(collector)
        patch_node(gone.pk, {"status": "resolved"})
        w.finding(package, "new1")
        per_document: list[set[str]] = []
        original = CollectionContext.submit_grift

        def spy(self: Any, document: Any, **kwargs: Any) -> Any:
            per_document.append({n["node"]["status"] for b in document["batches"] for n in b["nodes"]})
            return original(self, document, **kwargs)

        monkeypatch.setattr(CollectionContext, "submit_grift", spy)
        run_exposures(collector)  # the default bound: both fit in one batch, and still are not put in one
        assert per_document == [{"open"}, {"closed"}]

    @pytest.mark.spec("req-fedramp-20x-vdr-chunked-write-3")
    def test_a_close_never_shares_a_batch_with_an_opening(self) -> None:
        """Grok on PR #49: greedy packing put a close in the last opening batch, which could commit before a later
        opening batch failed. Sections are packed apart, so the closes start a batch of their own."""
        opening = [_group(n, 0) for n in range(3)]  # one row each
        closing = [_group(n, 0) for n in range(10, 12)]
        chunks = [c for section in (opening, closing) for c in chunking.pack(section, max_rows=4)]
        assert chunks == [opening, closing]  # the opening batch has room for both closes, and takes neither

    @pytest.mark.spec("req-fedramp-20x-vdr-chunked-write-4")
    def test_a_refused_batch_leaves_the_earlier_ones_and_the_next_run_sends_the_rest(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch  # noqa: F811
    ) -> None:
        self._world(2)
        monkeypatch.setattr(chunking, "CHUNK_ROWS", 1)
        build = exposures_module.documents

        def refuse_the_second(sections: Any, batch_of: Any) -> list[dict[str, Any]]:
            docs = build(sections, batch_of)
            # An edge to an entity that does not exist: core refuses that document at validation.
            docs[1]["batches"][0]["edges"][0]["edge"]["to_entity_id"] = "00000000-0000-7000-8000-0000000000ff"
            return docs

        monkeypatch.setattr(exposures_module, "documents", refuse_the_second)
        collector = _collector()
        run_exposures(collector, ok=False)
        assert len(vdr.VdrExposure.objects.live()) == 1  # the first batch committed on its own
        monkeypatch.setattr(exposures_module, "documents", build)
        job = run_exposures(collector)
        assert "Submitted 1 new exposure" in summary_of(job) and len(vdr.VdrExposure.objects.live()) == 2


@pytestmark_db
class TestMaxWritesInParts:
    @pytest.mark.spec("req-fedramp-20x-vdr-chunked-write-2")
    def test_a_chunked_run_lands_every_evaluation_in_several_batches(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch  # noqa: F811
    ) -> None:
        for key in ("a", "b", "c"):
            exposure(finding(key))
        monkeypatch.setattr(chunking, "CHUNK_ROWS", 1, raising=False)
        job = run_max(_register())
        assert _batches(max_module.BATCH_SOURCE) == 3
        assert len(_evaluations()) == 3
        assert "in 3 batch(es)" in summary_of(job)

    @pytest.mark.spec("req-fedramp-20x-vdr-chunked-write-4")
    def test_a_refused_batch_leaves_the_earlier_ones_and_the_next_run_sends_the_rest(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch  # noqa: F811
    ) -> None:
        for key in ("a", "b"):
            exposure(finding(key))
        monkeypatch.setattr(chunking, "CHUNK_ROWS", 1)
        build = max_module.documents

        def refuse_the_second(sections: Any, batch_of: Any) -> list[dict[str, Any]]:
            docs = build(sections, batch_of)
            # The edge names an exposure that does not exist: core refuses that document at validation.
            docs[1]["batches"][0]["edges"][0]["edge"]["to_key"]["key"]["finding_source_key"] = "no-such-finding"
            return docs

        monkeypatch.setattr(max_module, "documents", refuse_the_second)
        collector = _register()
        from tap_cares.runs import RunStatus
        from tap_cares.services import run_collection

        job = run_collection(collector)
        job.refresh_from_db()
        assert job.status == RunStatus.FAILED.value
        assert len(_evaluations()) == 1
        monkeypatch.setattr(max_module, "documents", build)
        assert "Submitted 1 new evaluation" in summary_of(run_max(collector))
        assert len(_evaluations()) == 2
