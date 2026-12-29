"""Summarizing a kept VDR document, as pure functions of the parsed document (`req-fedramp-20x-vdr-report-read`).

Every document here is built by the report action's own builder and is valid against its pinned schema, so the
summary is tested on exactly what the action keeps. Every value is invented (CVE-2099).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from tap_plugin.fedramp_20x_vdr.report import records as r
from tap_plugin.fedramp_20x_vdr.report import schemas
from tap_plugin.fedramp_20x_vdr.report import summary as s
from tap_plugin.fedramp_20x_vdr.searches import report_view as view

NOW = datetime(2026, 12, 5, 12, tzinfo=UTC)


def _key(n: int) -> dict[str, str]:
    return {"finding_source": "grype", "finding_source_key": f"k{n}", "component_ref": "c", "owner_kind": "container",
            "owner_ref": "o", "container_ref": "o"}  # fmt: skip


def _facts(n: int, **kw) -> r.ExposureFacts:
    base = {
        "key": _key(n), "open": True, "detected_at": NOW - timedelta(days=n), "created_at": NOW - timedelta(days=n),
        "detection_source": "grype", "finding_name": "finding", "vulnerabilities": ((f"CVE-2099-{n:04d}", "Heap overflow"),),
    }  # fmt: skip
    base.update(kw)
    return r.ExposureFacts(**base)


def _exc(kind: str) -> r.ExceptionFacts:
    return r.ExceptionFacts(kind=kind, justification=None, description="ruled", in_force_since=NOW - timedelta(days=2))


def _docs() -> dict[str, dict]:
    tf = r.Timeframes(
        fedramp_class="b", evaluation_hours=7 * 24, acceptance_hours=192 * 24, deadline_hours=lambda p, c: 720
    )
    facts = [
        _facts(1, evaluated=True, pain="N4", evaluated_at=NOW - timedelta(hours=20), internet_reachable=True,
               likely_exploitable=False),
        _facts(2),  # not evaluated, nothing analyzed: every optional field absent
        _facts(40, evaluated=True, pain="N3", evaluated_at=NOW - timedelta(days=39), open=False,
               closed_at=NOW - timedelta(days=1)),
        _facts(3, evaluated=True, pain="N2", evaluated_at=NOW - timedelta(days=2), exceptions=(_exc("accepted-risk"),)),
        _facts(4, exceptions=(_exc("false-positive"),)),
    ]  # fmt: skip
    periods = {"vdt": (NOW - timedelta(days=30), NOW), "avi": (NOW - timedelta(days=30), NOW)}
    docs = r.build_documents(
        facts, uri="https://example.com/cpo", periods=periods, generated_at=NOW, tf=tf, scheme="algo"
    )
    for kind, doc in docs.by_kind().items():
        assert schemas.validate(kind, doc) == []
    return docs.by_kind()


@pytest.mark.spec("req-fedramp-20x-vdr-report-read-4")
class TestRecords:
    def test_each_kind_yields_its_own_arrays_in_document_order(self):
        docs = _docs()
        assert [rec.side for rec in s.records("vdt", docs["vdt"])] == ["active"] * len(docs["vdt"]["vulnerabilities"])
        assert {rec.side for rec in s.records("avi", docs["avi"])} == {"accepted"}
        sides = [rec.side for rec in s.records("mrh", docs["mrh"])]
        assert sides == sorted(sides, key=["active", "accepted"].index)  # active first, then accepted
        assert set(sides) == {"active", "accepted"}
        assert all(rec.rationale for rec in s.records("avi", docs["avi"]))

    def test_an_absent_field_is_not_stated_never_false(self):
        docs = _docs()
        rows = {row["description"].split()[0]: row for row in map(s.row, s.records("vdt", docs["vdt"]))}
        bare = rows["CVE-2099-0002"]
        assert (
            bare["rating"] == s.NOT_RATED and bare["internet_reachable"] is None and bare["likely_exploitable"] is None
        )
        assert bare["evaluated_at"] is None and bare["disposition"] == s.ACTIVE
        full = rows["CVE-2099-0001"]
        assert full["rating"] == "N4" and full["internet_reachable"] == "reachable"
        assert full["likely_exploitable"] == "not likely"

    def test_cards_count_the_document(self):
        docs = _docs()
        vdt = s.cards("vdt", docs["vdt"])
        assert vdt["records"] == len(docs["vdt"]["vulnerabilities"])
        assert vdt["not_evaluated"] == sum("evaluationCompletedAt" not in v for v in docs["vdt"]["vulnerabilities"])
        assert vdt["internet_reachable"] == 1 and vdt["reachability_not_stated"] == vdt["records"] - 1
        assert (
            vdt["open"]
            + vdt["remediated"]
            + vdt["false_positive"]
            + vdt["fully_mitigated"]
            + vdt["partially_mitigated"]
            == vdt["records"]
        )
        mrh = s.cards("mrh", docs["mrh"])
        assert mrh["active"] == len(docs["mrh"]["activeVulnerabilities"])
        assert mrh["accepted"] == len(docs["mrh"]["acceptedVulnerabilities"]) == 1

    def test_card_rows_follow_the_shared_tones_and_never_tone_a_rating(self):
        docs = _docs()
        for kind in ("vdt", "avi", "mrh"):
            rows = view.card_rows(kind, docs[kind])
            tones = {row["card"]: row["tone"] for row in rows}
            assert tones["Overdue"] == "bad"
            assert set(tones.values()) <= {"neutral", "bad", "warn", "good"}
            assert not any(label[:1] == "N" and label[1:2].isdigit() for label in tones)

    @pytest.mark.spec("req-fedramp-20x-vdr-page-report-vdt-5")
    def test_a_card_with_a_dedicated_table_links_to_its_page_when_it_counts_a_record(self):
        docs = _docs()
        for kind in ("vdt", "avi", "mrh"):
            counts = s.cards(kind, docs[kind])
            rows = {row["card"]: row for row in view.card_rows(kind, docs[kind], "report-1")}
            for label, key in (("Overdue", "overdue"), ("Not evaluated", "not_evaluated")):
                if label not in rows:
                    continue
                expected = view.only_url(kind, key, "report-1") if counts[key] else None
                assert rows[label]["url"] == expected
            assert all(row["url"] is None for label, row in rows.items() if label not in ("Overdue", "Not evaluated"))
            # No report in hand, no address: the figure stays plain text.
            assert all(row["url"] is None for row in view.card_rows(kind, docs[kind]))
        assert view.only_url("vdt", "not_evaluated", "a b") == "/fedramp-20x-vdr/reports/vdt/not-evaluated?report_id=a+b"


@pytest.mark.spec("req-fedramp-20x-vdr-report-read-4")
class TestBreakdown:
    def test_every_category_is_listed_even_at_zero(self):
        docs = _docs()
        rows = s.breakdown("vdt", docs["vdt"], "rating")
        assert [row["label"] for row in rows] == [*s.RATINGS, s.NOT_RATED]
        assert sum(row["n"] for row in rows) == len(docs["vdt"]["vulnerabilities"])
        disp = s.breakdown("vdt", docs["vdt"], "disposition")
        assert [row["label"] for row in disp] == [s.ACTIVE, *s.DISPOSITIONS]

    def test_mrh_rows_carry_both_sides(self):
        docs = _docs()
        rows = s.breakdown("mrh", docs["mrh"], "rating")
        assert {row["series"] for row in rows} == {"active", "accepted"}
        assert sum(row["n"] for row in rows) == s.cards("mrh", docs["mrh"])["records"]

    def test_exposure_is_a_three_by_three_grid_with_not_stated(self):
        rows = s.breakdown("vdt", _docs()["vdt"], "exposure")
        assert len(rows) == 9 and {row["label"] for row in rows} >= {s.NOT_STATED}
        assert sum(row["n"] for row in rows if row["label"] == "internet-reachable") == 1

    def test_months_are_calendar_months_oldest_first(self):
        rows = s.breakdown("mrh", _docs()["mrh"], "detected_month")
        months = [row["label"] for row in rows]
        assert months == sorted(months) and all(len(m) == 7 for m in months)

    def test_an_unknown_axis_is_refused(self):
        with pytest.raises(ValueError, match="unknown breakdown"):
            s.breakdown("vdt", _docs()["vdt"], "severity")


@pytest.mark.spec("req-fedramp-20x-vdr-page-report-record-1")
def test_one_record_in_full_names_every_field_and_marks_absence():
    docs = _docs()
    [rec] = s.find(
        "avi", docs["avi"], docs["avi"]["acceptedVulnerabilities"][0]["vulnerabilityDetail"]["providerTrackingId"]
    )
    facts = {row["field"]: row["value"] for row in s.facts(rec)}
    assert facts["Accepted"] == "yes" and facts["Acceptance rationale"]
    assert facts["Projected next reduction"] is None  # the action never states one (req-fedramp-20x-vdr-next-reduction)
    assert s.reductions(rec) == []


@pytest.mark.spec("req-fedramp-20x-vdr-report-read-2")
def test_every_kind_reads_every_schema_file_it_was_ever_written_against():
    recorded = schemas.sources()
    for kind, names in schemas.READ_FILES.items():
        assert names[-1] == schemas.KIND_FILES[kind]  # the current file is the newest
        for name in names:
            assert name in recorded  # vendored and pinned by digest (req-fedramp-20x-vdr-schemas)


@pytest.mark.spec("req-fedramp-20x-vdr-report-read-1")
class TestParse:
    def test_a_valid_document_parses(self):
        import json

        doc = _docs()["vdt"]
        assert s.parse("vdt", json.dumps(doc).encode()) == doc

    @pytest.mark.parametrize(
        ("kind", "body", "reason"),
        [
            ("vdt", b"\xff\xfe", "not_json"),
            ("vdt", b"{", "not_json"),
            ("vdt", b"[]", "not_json"),
            ("vdt", b'{"acceptedVulnerabilities": []}', "shape"),
            ("mrh", b'{"activeVulnerabilities": []}', "shape"),
            ("avi", b'{"acceptedVulnerabilities": {}}', "shape"),
        ],
    )
    def test_bytes_it_cannot_read_are_refused(self, kind, body, reason):
        with pytest.raises(s.ReportUnreadable) as err:
            s.parse(kind, body)
        assert err.value.reason == reason

    @pytest.mark.spec("req-fedramp-20x-vdr-report-read-5")
    def test_the_schema_is_not_re_run_on_read(self, monkeypatch):
        """Q255 a: the bytes passed the write gate; the read trusts them once their digest and size match."""
        import json

        def refuse(*args, **kwargs):
            raise AssertionError("schema validation ran on read")

        doc = _docs()["mrh"]  # built and validated as the action does, before the read is watched
        monkeypatch.setattr(schemas, "validate_file", refuse)
        monkeypatch.setattr(schemas, "validate", refuse)
        assert s.parse("mrh", json.dumps(doc).encode()) == doc


@pytest.mark.spec("req-fedramp-20x-vdr-report-read-5")
@pytest.mark.parametrize("kind", ["vdt", "avi", "mrh"])
def test_a_malformed_record_is_a_stated_refusal_not_a_raw_error(kind):
    """No schema re-run on read (Q255 a): a record no write gate checked is refused by name when projected."""
    doc = _docs()[kind]
    array = s.RECORD_ARRAYS[kind][0]
    doc[array] = [{"not": "a record"}]
    projections = (
        lambda: s.cards(kind, doc),  # reads optional fields only, so it may count the record and pass
        lambda: [s.row(rec) for rec in s.records(kind, doc)],
        lambda: s.breakdown(kind, doc, "detected_month"),
        lambda: view.card_rows(kind, doc),
    )
    refused = 0
    for project in projections:
        try:
            with s.shaped():
                project()
        except s.ReportUnreadable as err:  # anything else is a raw error and fails the test
            assert err.reason == "shape"
            refused += 1
    assert refused >= 2  # the rows and the month breakdown need a tracking ID and a detection
