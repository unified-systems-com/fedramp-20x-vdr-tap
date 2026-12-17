"""The pure core of the VDR report action: schemas, screen, mapping and documents.

Spec: specs/spec-fedramp-20x-vdr-v0.md (req-fedramp-20x-vdr-schemas, -mapping, -report, -period). Django-free.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, date, datetime, timedelta

import pytest
from tap_plugin.fedramp_20x_vdr.report import records as r
from tap_plugin.fedramp_20x_vdr.report import schemas
from tap_plugin.fedramp_20x_vdr.report.screen import ScreenRejected, screen

T0 = datetime(2026, 6, 1, tzinfo=UTC)
NOW = datetime(2026, 12, 5, 12, tzinfo=UTC)
KEY = {
    "finding_source": "grype", "finding_source_key": "k1", "component_ref": "c", "owner_kind": "container",
    "owner_ref": "o", "container_ref": "o",
}


def _tf(hours: int | None = 720) -> r.Timeframes:
    return r.Timeframes(fedramp_class="b", evaluation_hours=7 * 24, acceptance_hours=192 * 24, deadline_hours=lambda p, c: hours)


def _facts(**kw) -> r.ExposureFacts:
    base = {
        "key": KEY, "open": True, "detected_at": NOW - timedelta(days=1), "created_at": NOW - timedelta(days=1),
        "detection_source": "grype", "finding_name": "finding", "vulnerabilities": (("CVE-2026-0001", "Heap overflow"),),
    }
    base.update(kw)
    return r.ExposureFacts(**base)


def _exc(kind, justification=None, description="reason", since=NOW - timedelta(days=2)) -> r.ExceptionFacts:
    return r.ExceptionFacts(kind=kind, justification=justification, description=description, in_force_since=since)


def _docs(*facts, limit=None, generated_at=NOW):
    periods = {"vdt": (NOW - timedelta(days=30), generated_at), "avi": (NOW - timedelta(days=30), generated_at)}
    return r.build_documents(
        facts, uri="https://example.com/cpo", periods=periods, generated_at=generated_at, tf=_tf(), scheme="algo", limit=limit,
    )


class TestSchemas:
    @pytest.mark.spec("req-fedramp-20x-vdr-schemas-1")
    def test_vendored_files_match_their_recorded_digests(self):
        from importlib import resources

        base = resources.files("tap_plugin.fedramp_20x_vdr").joinpath("data/fedramp")
        recorded = schemas.sources()
        assert set(recorded) == {*schemas.KIND_FILES.values(), schemas.COMMON_FILE}
        for name, meta in recorded.items():
            assert hashlib.sha256(base.joinpath(name).read_bytes()).hexdigest() == meta["sha256"], name

    @pytest.mark.spec("req-fedramp-20x-vdr-schemas-1")
    def test_identity_is_the_schema_id_and_version(self):
        assert schemas.schema_identity("vdt") == (
            "https://fedramp.gov/schemas/fedramp-vulnerability-detail-report-schema-2026-06-24.json", "0.1.1",
        )

    @pytest.mark.spec("req-fedramp-20x-vdr-schemas-2")
    def test_validation_resolves_references_offline(self, monkeypatch):
        import socket

        def refuse(*a, **k):
            raise AssertionError("validation reached the network")

        monkeypatch.setattr(socket, "create_connection", refuse)
        monkeypatch.setattr(socket.socket, "connect", refuse)
        for kind, doc in _docs(_facts()).by_kind().items():
            assert schemas.validate(kind, doc) == [], kind

    @pytest.mark.spec("req-fedramp-20x-vdr-report-action-4")
    def test_checked_returns_identities_or_rejects_all(self):
        docs = _docs(_facts()).by_kind()
        assert schemas.checked(docs)["vdt"] == schemas.schema_identity("vdt")
        docs["avi"]["reportPeriod"]["to"] = "soon"
        with pytest.raises(schemas.SchemaRejected) as err:
            schemas.checked(docs)
        assert list(err.value.errors) == ["avi"] and "/reportPeriod/to" in str(err.value)
        assert "accepted-vulnerability-info" in str(err.value)

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-11")
    def test_checked_screens_text_changed_after_the_builder(self):
        docs = _docs(_facts()).by_kind()
        docs["vdt"]["vulnerabilities"][0]["vulnerabilityDescription"] = "see https://internal.example/x"
        with pytest.raises(ScreenRejected) as err:
            schemas.checked(docs)
        assert err.value.field == "/vulnerabilities/0/vulnerabilityDescription"
        assert err.value.tracking_id.startswith("vdr-exposure:") and "internal.example" not in str(err.value)

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-11")
    def test_uri_exemption_is_the_top_level_field_only(self):
        docs = _docs(_facts()).by_kind()
        docs["vdt"]["vulnerabilities"][0]["certificationPackageOverviewUri"] = "https://internal.example/x"
        with pytest.raises(ScreenRejected) as err:
            schemas.checked(docs)
        assert err.value.field == "/vulnerabilities/0/certificationPackageOverviewUri"

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-11")
    def test_a_dirty_property_name_is_rejected_by_position(self):
        docs = _docs(_facts()).by_kind()
        docs["vdt"]["vulnerabilities"][0]["https://internal.example/x"] = "value"
        with pytest.raises(ScreenRejected) as err:
            schemas.checked(docs)
        assert err.value.field.startswith("/vulnerabilities/0/<property ") and "internal.example" not in str(err.value)

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-11")
    def test_a_schema_error_never_quotes_the_value(self):
        doc = _docs(_facts()).vdt
        doc["reportPeriod"]["to"] = 12345  # wrong type, carrying a value the message must not quote
        errors = schemas.validate("vdt", doc)
        assert errors and all("12345" not in e for e in errors)
        docs = _docs(_facts()).by_kind()
        docs["vdt"]["reportPeriod"]["to"] = "see https://secret.example/x"
        with pytest.raises(ScreenRejected) as err:
            schemas.checked(docs)
        assert "secret.example" not in str(err.value)

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-11")
    def test_the_uri_exemption_is_for_a_string_only(self):
        docs = _docs(_facts()).by_kind()
        docs["vdt"]["certificationPackageOverviewUri"] = {"note": "see https://secret.example/x"}
        with pytest.raises(ScreenRejected) as err:
            schemas.checked(docs)
        assert err.value.field == "/certificationPackageOverviewUri/note"

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-11")
    def test_a_dirty_tracking_id_is_not_echoed(self):
        docs = _docs(_facts()).by_kind()
        docs["vdt"]["vulnerabilities"][0]["providerTrackingId"] = "https://secret.example/x"
        with pytest.raises(ScreenRejected) as err:
            schemas.checked(docs)
        assert err.value.tracking_id == "vdt" and "secret.example" not in str(err.value)

    @pytest.mark.spec("req-fedramp-20x-vdr-report-action-4")
    def test_checked_requires_all_three_documents(self):
        docs = _docs(_facts()).by_kind()
        del docs["avi"]
        with pytest.raises(schemas.SchemaRejected, match="document missing"):
            schemas.checked(docs)
        with pytest.raises(schemas.SchemaRejected):
            schemas.checked({})

    @pytest.mark.spec("req-fedramp-20x-vdr-schemas-3")
    def test_a_malformed_uri_is_a_schema_error_not_a_crash(self):
        doc = _docs(_facts()).vdt
        doc["certificationPackageOverviewUri"] = "http://["
        assert any(e.startswith("/certificationPackageOverviewUri") for e in schemas.validate("vdt", doc))

    @pytest.mark.spec("req-fedramp-20x-vdr-schemas-3")
    def test_formats_are_checked(self):
        doc = _docs(_facts()).vdt
        doc["vulnerabilities"][0]["detection"]["detectedAt"] = "yesterday"
        doc["certificationPackageOverviewUri"] = "not a uri"
        errors = schemas.validate("vdt", doc)
        assert any("detectedAt" in e for e in errors) and any(e.startswith("/certificationPackageOverviewUri") for e in errors)

    @pytest.mark.spec("req-fedramp-20x-vdr-schemas-3")
    def test_a_naive_timestamp_is_refused(self):
        doc = _docs(_facts()).vdt
        doc["reportPeriod"]["from"] = "2026-12-01T00:00:00"
        assert any("/reportPeriod/from" in e for e in schemas.validate("vdt", doc))


class TestScreen:
    @pytest.mark.parametrize("text,pattern", [
        ("see https://internal.example/x", "url"),
        ("ops@corp.example.com", "email"),
        ("host 10.1.2.3 exposed", "ipv4"),
        ("fe80::1 link", "ipv6"),
        ("db.internal.lan:5432 open", "host_port"),
        ("localhost:8080", "host_port"),
        ("connect to db:5432", "host_port"),
        ("redis01:6379 open", "host_port"),
        ("in /etc/app/config.yml", "unix_path"),
        ("C:\\Program Files\\app", "windows_path"),
        ("access \\\\server\\share\\config", "windows_path"),
        ("visit www.internal.example/admin", "url"),
        ("www.internal.example", "url"),
        ("www.intranet", "url"),
        ("//fileserver/share/config", "windows_path"),
        ("see //fileserver/share/x", "windows_path"),
        ("\\\\?\\UNC\\server\\share", "windows_path"),
        ("\\\\.\\pipe\\name", "windows_path"),
        ("see intranet.corp.example/wiki", "url"),
    ])
    def test_matches(self, text, pattern):
        assert screen(text) == pattern

    @pytest.mark.parametrize("text", [
        "CVE-2026-0001 Heap overflow in libfoo",
        "Due 2026-12-05 (class b, N5, lev_irv; VDR-TFR-PVR)",
        "Past 12 hours from detection at 12:00:00",
        "and/or input validation",
    ])
    def test_clean_text_passes(self, text):
        assert screen(text) is None


class TestMapping:
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-2")
    def test_tracking_id_is_the_regscale_external_id(self):
        import json

        canon = json.dumps({f: KEY[f] for f in r.EXPOSURE_KEY_FIELDS}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        assert r.tracking_id(KEY) == "vdr-exposure:" + hashlib.sha256(canon.encode()).hexdigest()

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-1")
    def test_two_containers_two_records(self):
        other = dict(KEY, container_ref="o2", owner_ref="o2")
        docs = _docs(_facts(), _facts(key=other))
        ids = {v["providerTrackingId"] for v in docs.vdt["vulnerabilities"]}
        assert len(ids) == 2

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-3")
    def test_required_fields_without_detection_time_or_vulnerability(self):
        rec = _docs(_facts(detected_at=None, vulnerabilities=())).vdt["vulnerabilities"][0]
        assert {"providerTrackingId", "detection", "vulnerabilityDescription"} <= set(rec)
        assert rec["vulnerabilityDescription"] == "finding"
        assert "no detection time" in rec["supplementaryRiskInformation"]

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-4")
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-14")
    def test_unknown_is_omitted_and_unevaluated_is_reported(self):
        rec = _docs(_facts(evaluated=False)).vdt["vulnerabilities"][0]
        for absent in ("currentRating", "isLikelyExploitable", "isInternetReachable", "evaluationCompletedAt"):
            assert absent not in rec
        assert "Not evaluated under scheme algo" in rec["supplementaryRiskInformation"]
        assert "overdueStatus" in rec

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-4")
    @pytest.mark.parametrize("evaluated", [True, False])
    def test_each_missing_record_is_named_evaluated_or_not(self, evaluated):
        text = _docs(_facts(evaluated=evaluated, pain="N2" if evaluated else None)).vdt["vulnerabilities"][0]["supplementaryRiskInformation"]
        assert "Likely exploitability not analyzed" in text and "Internet reachability not analyzed" in text
        assert "LEV not evaluated" not in text and "IRV not evaluated" not in text

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-4")
    @pytest.mark.parametrize("evaluated", [True, False])
    def test_a_covering_record_names_nothing_and_fills_the_flag(self, evaluated):
        rec = _docs(_facts(evaluated=evaluated, likely_exploitable=False, internet_reachable=True)).vdt["vulnerabilities"][0]
        text = rec["supplementaryRiskInformation"]
        assert "not analyzed" not in text
        assert (rec["isLikelyExploitable"], rec["isInternetReachable"]) == (False, True)

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-14")
    def test_unevaluated_closed_inside_the_period_and_in_mrh(self):
        closed = _facts(key=dict(KEY, finding_source_key="k2"), evaluated=False, open=False, closed_at=NOW - timedelta(days=3))
        docs = _docs(_facts(evaluated=False), closed)
        dispositions = sorted(v.get("finalDisposition", "active") for v in docs.vdt["vulnerabilities"])
        assert dispositions == ["Remediated", "active"]
        assert len(docs.mrh["activeVulnerabilities"]) == 2

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-5")
    @pytest.mark.parametrize("facts,expected", [
        (_facts(exceptions=(_exc("false-positive"),)), r.FALSE_POSITIVE),
        (_facts(exceptions=(_exc("not-affected", "component-not-present"),)), r.FALSE_POSITIVE),
        (_facts(open=False, closed_at=NOW), r.REMEDIATED),
        (_facts(exceptions=(_exc("not-affected", "inline-mitigations-already-exist"),)), r.FULLY_MITIGATED),
        (_facts(exceptions=(_exc("accepted-risk"),)), r.ACCEPTED),
        (_facts(exceptions=(_exc("operational-requirement"),)), r.ACCEPTED),
        (_facts(exceptions=(_exc("mitigated"),)), r.PARTIALLY_MITIGATED),
        (_facts(), r.ACTIVE),
        # overlaps: false positive wins over closed; fully mitigated wins over the 192-day rule
        (_facts(open=False, closed_at=NOW, exceptions=(_exc("false-positive"),)), r.FALSE_POSITIVE),
        (_facts(detected_at=T0 - timedelta(days=200), exceptions=(_exc("not-affected", "inline-mitigations-already-exist"),)), r.FULLY_MITIGATED),
        (_facts(detected_at=T0 - timedelta(days=200), exceptions=(_exc("mitigated"),)), r.ACCEPTED),
    ])
    def test_disposition_table(self, facts, expected):
        assert r.disposition(facts, NOW, _tf()).value == expected

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-5")
    @pytest.mark.parametrize("pain", ["N0", "N1", None])
    def test_a_mitigated_exception_is_partially_mitigated_even_with_a_backed_n0(self, pain):
        """Q200: PAIN never makes a mitigated exposure fully mitigated; only an inline-mitigations not-affected does."""
        facts = _facts(evaluated=True, pain=pain, exceptions=(_exc("mitigated"),))
        assert r.disposition(facts, NOW, _tf()).value == r.PARTIALLY_MITIGATED

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-6")
    def test_accepted_two_ways(self):
        by_exception = _facts(exceptions=(_exc("accepted-risk", description="business need"),))
        by_rule = _facts(key=dict(KEY, finding_source_key="k2"), detected_at=NOW - timedelta(days=193))
        docs = _docs(by_exception, by_rule)
        rationales = sorted(e["acceptanceRationale"] for e in docs.avi["acceptedVulnerabilities"])
        assert rationales == ["Not fully mitigated or remediated within 192 days of detection (VER-TFR-MAV)", "accepted-risk: business need"]
        assert docs.vdt["vulnerabilities"] == []

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-6")
    def test_rule_rationale_names_the_configured_days(self):
        tf = r.Timeframes(fedramp_class="b", evaluation_hours=7 * 24, acceptance_hours=30 * 24, deadline_hours=lambda p, c: 720)
        facts = _facts(detected_at=NOW - timedelta(days=31))
        rationale, _ = r.acceptance_rationale(facts, r.disposition(facts, NOW, tf), tf)
        assert "within 30 days" in rationale

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-6")
    def test_empty_rationale_warns(self):
        docs = _docs(_facts(exceptions=(_exc("accepted-risk", description=""),)))
        assert docs.avi["acceptedVulnerabilities"][0]["acceptanceRationale"] == "accepted-risk exception recorded with no rationale"
        assert len(docs.warnings) == 1

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-7")
    def test_false_positive_reported_not_rated(self):
        rec = _docs(_facts(pain="N4", exceptions=(_exc("false-positive"),))).vdt["vulnerabilities"][0]
        assert rec["finalDisposition"] == "False Positive"
        assert "currentRating" not in rec and "overdueStatus" not in rec

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-8")
    def test_three_overdue_causes(self):
        kev = r.overdue(_facts(kev=True, kev_due_date=date(2026, 12, 1)), NOW, _tf())
        evu = r.overdue(_facts(detected_at=NOW - timedelta(days=8)), NOW, _tf())
        pvr = r.overdue(_facts(detected_at=NOW - timedelta(days=3), evaluated_at=NOW - timedelta(days=2), pain="N5"), NOW, _tf(hours=12))
        for status, marker in ((kev, "VDR-TFR-KEV"), (evu, "VER-TFR-EVU"), (pvr, "VDR-TFR-PVR")):
            assert status["isOverdue"] is True and marker in status["explanation"]
        assert "No FedRAMP timeframe" in r.overdue(_facts(evaluated_at=NOW, pain="N1"), NOW, _tf(hours=None))["explanation"]

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-9")
    def test_reductions_from_history(self):
        v = [(T0, "N5"), (T0 + timedelta(days=1), "N3"), (T0 + timedelta(days=2), "N3"), (T0 + timedelta(days=3), "N2")]
        assert [e["rating"] for e in r.reductions(v)] == [3, 2]
        assert r.reductions([]) is None
        assert r.reductions([(T0, None), (T0, "N4")]) == []

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-10")
    def test_nothing_exploit_enabling(self):
        key = dict(KEY, finding_source_key="MARKER-key", component_ref="MARKER-component")
        docs = _docs(_facts(key=key, finding_name="name"))
        import json

        assert "MARKER" not in json.dumps(docs.by_kind())

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-11")
    @pytest.mark.parametrize("override,field", [
        ({"vulnerabilities": (), "finding_name": "leak at https://intranet.example/a"}, "vulnerabilityDescription"),
        ({"detection_source": "scanner on 10.0.0.5"}, "detection.detectionSource"),
        ({"vulnerabilities": (("GHSA-1", "fixed in /opt/app/lib"),)}, "vulnerabilityDescription"),
        ({"exceptions": (_exc("accepted-risk", description="ask admin@corp.example.com"),)}, "acceptanceRationale"),
    ])
    def test_every_text_screened(self, override, field):
        """A match is cut, marked and recorded; the run does not fail (George, Q19 b; Q21 a(i), b, c)."""
        docs = _docs(_facts(**override))
        [cut] = docs.removals
        assert cut.field == field and cut.tracking_id.startswith("vdr-exposure:")
        body = json.dumps(docs.by_kind())
        assert cut.removed not in body and f"[removed: {cut.pattern}]" in body
        assert schemas.checked(docs.by_kind())  # the scrubbed documents pass the final gate

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-12")
    def test_closed_inside_the_period_only(self):
        start = NOW - timedelta(days=30)
        inside = _facts(open=False, closed_at=NOW - timedelta(days=10))
        before = _facts(key=dict(KEY, finding_source_key="k2"), open=False, closed_at=start - timedelta(days=1))
        docs = _docs(inside, before)
        assert len(docs.vdt["vulnerabilities"]) == 1
        assert len(docs.mrh["activeVulnerabilities"]) == 2


class TestDocuments:
    @pytest.mark.spec("req-fedramp-20x-vdr-period-4")
    def test_empty_period_is_three_valid_documents(self):
        docs = _docs()
        for kind, doc in docs.by_kind().items():
            assert schemas.validate(kind, doc) == [], kind
        assert docs.vdt["vulnerabilities"] == [] and docs.avi["acceptedVulnerabilities"] == []

    @pytest.mark.spec("req-fedramp-20x-vdr-report-action-7")
    def test_self_test_limit_is_one_record_each(self):
        many = [_facts(key=dict(KEY, finding_source_key=f"k{i}")) for i in range(5)]
        docs = _docs(*many, limit=1)
        assert len(docs.vdt["vulnerabilities"]) == 1 and len(docs.mrh["activeVulnerabilities"]) == 1
        mixed = _docs(_facts(), _facts(key=dict(KEY, finding_source_key="acc"), exceptions=(_exc("accepted-risk"),)), limit=1)
        assert len(mixed.mrh["activeVulnerabilities"]) + len(mixed.mrh["acceptedVulnerabilities"]) == 1
        assert len(mixed.avi["acceptedVulnerabilities"]) == 1
        for kind, doc in docs.by_kind().items():
            assert schemas.validate(kind, doc) == [], kind

    @pytest.mark.spec("req-fedramp-20x-vdr-period-8")
    def test_a_period_that_does_not_run_forward_is_refused(self):
        with pytest.raises(ValueError, match="does not run forward"):
            r.build_documents([], uri="https://example.com/cpo", periods={"vdt": (NOW, NOW), "avi": (NOW - timedelta(days=1), NOW)},
                              generated_at=NOW, tf=_tf(), scheme="algo")

    def test_full_record_validates(self):
        facts = _facts(
            evaluated=True, likely_exploitable=True, internet_reachable=False, pain="N3", evaluated_at=NOW - timedelta(hours=1),
            pain_versions=((T0, "N5"), (NOW - timedelta(hours=1), "N3")), cve_ids=("CVE-2026-0001",), kev=True,
            kev_added=date(2026, 11, 1), kev_due_date=date(2026, 12, 20), epss_score=0.12345, epss_date=date(2026, 12, 4),
        )
        docs = _docs(facts)
        for kind, doc in docs.by_kind().items():
            assert schemas.validate(kind, doc) == [], kind
        rec = docs.vdt["vulnerabilities"][0]
        assert rec["currentRating"] == 3 and rec["painReductionEvents"][0]["rating"] == 3


class TestScrub:
    """Remove, mark and record (George, Q19 b; Q21 a(i), b verbatim, c marker)."""

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-11")
    @pytest.mark.parametrize("text,out,cuts", [
        ("see 203.0.113.5:8443 for the proof", "see [removed: ipv4] for the proof", [("ipv4", "203.0.113.5:8443")]),
        ("db01.example:8443", "[removed: host_port]", [("host_port", "db01.example:8443")]),
        ("C:\\x\\y and /opt/app/lib", "[removed: windows_path] and [removed: unix_path]",
         [("windows_path", "C:\\x\\y"), ("unix_path", "/opt/app/lib")]),
        ("Due 2026-12-01 12:00:00 UTC", "Due 2026-12-01 12:00:00 UTC", []),
    ])  # fmt: skip
    def test_a_match_is_cut_whole_marked_and_recorded_verbatim(self, text, out, cuts):
        from tap_plugin.fedramp_20x_vdr.report.screen import screen, scrub

        removals: list = []
        assert scrub("vdr-exposure:" + "0" * 64, "f", text, removals) == out
        assert [(r.pattern, r.removed) for r in removals] == cuts
        assert all(r.field == "f" for r in removals) and screen(out) is None


class TestWithdrawn:
    """Q52 option a: a withdrawn finding is never counted as remediated."""

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-16")
    def test_withdrawn_is_its_own_disposition_not_remediated(self):
        disp = r.disposition(_facts(open=False, closed_at=NOW, withdrawn_at=NOW - timedelta(hours=1)), NOW, _tf())
        assert disp.value == r.WITHDRAWN and disp.value != r.REMEDIATED
        assert disp.since == NOW - timedelta(hours=1)

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-16")
    def test_a_false_positive_exception_still_wins_over_withdrawn(self):
        facts = _facts(open=False, withdrawn_at=NOW, exceptions=(_exc("false-positive"),))
        assert r.disposition(facts, NOW, _tf()).value == r.FALSE_POSITIVE

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-16")
    def test_a_withdrawn_record_is_left_out_of_every_document_and_its_counts(self):
        """Q55b F3: the reports show the environment as it is now, so a withdrawn exposure is in none of them."""
        gone = _facts(key=dict(KEY, finding_source_key="k2"), open=False, closed_at=NOW, withdrawn_at=NOW,
                      withdrawal_reason="target_not_returned")  # fmt: skip
        held = _facts(key=dict(KEY, finding_source_key="k3"), exceptions=(_exc("accepted-risk"),), withdrawn_at=NOW)
        docs = _docs(_facts(), gone, held)
        everything = json.dumps(docs.by_kind())
        for out in (gone, held):
            assert r.tracking_id(out.key) not in everything
        assert len(docs.vdt["vulnerabilities"]) == 1 and docs.avi["acceptedVulnerabilities"] == []
        assert len(docs.mrh["activeVulnerabilities"]) == 1 and docs.mrh["acceptedVulnerabilities"] == []
        assert "Remediated" not in everything
        assert docs.withdrawn == {r.tracking_id(gone.key): "target_not_returned", r.tracking_id(held.key): None}

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-16")
    @pytest.mark.parametrize("reason", ["not_returned", "ignored_at_source", "a-value-nobody-documented", None])
    def test_any_reason_is_accepted_and_kept(self, reason):
        gone = _facts(open=False, withdrawn_at=NOW, withdrawal_reason=reason)
        docs = _docs(gone)
        assert docs.vdt["vulnerabilities"] == [] and docs.withdrawn == {r.tracking_id(gone.key): reason}
