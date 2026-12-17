"""TAP FedRAMP 20x VDR plugin AppConfig."""

from tap_plugins.base import TapPluginConfig


class FedrampVdrConfig(TapPluginConfig):
    def ready(self) -> None:
        super().ready()  # MUST run first: it loads tap-plugin.toml

        # Inside ready(), not at module top, to keep app loading light.
        from tap_plugin.fedramp_20x_vdr.collectors.coverage_snapshot.collector import CoverageSnapshotCollector
        from tap_plugin.fedramp_20x_vdr.collectors.vdr_exposures.collector import VdrExposuresCollector
        from tap_plugin.fedramp_20x_vdr.collectors.vdr_max.collector import VdrMaxCollector
        from tap_plugin.fedramp_20x_vdr.methods import register_method

        from tap_cares.registry import register_collector

        register_collector(
            key="vdr_exposures",
            scope="fedramp_20x_vdr",
            cls=VdrExposuresCollector,
            name="FedRAMP 20x VDR Exposures",
            description=(
                "Keeps one VDR exposure per finding, component, container and owner the finding reach names: mints "
                "new ones open, closes those the reach no longer has (only on positive evidence) and reopens those "
                "that return. Every evaluation method evaluates these, so schedule it before the methods. Reads the "
                "grid, calls no external service and needs no credential."
            ),
        )

        register_collector(
            key="vdr_max",
            # Stable scope (the plugin slug), so the collector's derived entity id survives module
            # renames (req-tap-cares-collector-model-10).
            scope="fedramp_20x_vdr",
            cls=VdrMaxCollector,
            name="FedRAMP 20x VDR Max Evaluations",
            description=(
                "Gives every open VDR exposure an evaluation of scheme max with every factor unset, which "
                "every Search reads as the worst case. Reads the grid, calls no external service and needs no "
                "credential. Never touches an evaluation that already exists."
            ),
        )
        # The on-board method's scheme (req-fedramp-20x-vdr-method). It sets no factor, so it backs nothing; `max` is
        # where people evidence factors, so a person's evidence counts on it.
        register_method(
            scheme="max",
            evaluator="vdr_max",
            collector=("fedramp_20x_vdr", "vdr_max"),
            accepts_evidence=True,
            documented_defaults=(),  # it sets no factor, so it rests on no default
        )

        register_collector(
            key="coverage_snapshot",
            scope="fedramp_20x_vdr",
            cls=CoverageSnapshotCollector,
            name="FedRAMP 20x VDR Coverage Snapshot",
            description=(
                "Records the two coverage summaries (how much of the inventory carries the data classification "
                "it should, and the responsibility coverage) as search snapshots each run, so coverage can be read "
                "over time. Reads the grid, calls no external service and needs no credential. The Searches it "
                "records are seeded by the playground; a grid missing either fails the run and writes nothing."
            ),
        )

        # The VDR report action (req-fedramp-20x-vdr-report-action): builds, validates and keeps the three FedRAMP
        # documents for one offering and scheme. Configurable: an operator makes its configurations; none is seeded.
        from tap_plugin.fedramp_20x_vdr.actions.vdr_report.action import VdrReportAction

        from tap_cares.registry import register_action

        register_action(
            "vdr_report",
            VdrReportAction,
            scope="fedramp_20x_vdr",
            name="FedRAMP 20x VDR Report",
            description=(
                "Builds the three FedRAMP 20x VDR documents (Vulnerability Detail Report, Accepted Vulnerability "
                "Info, Historical VER Activity) for one offering and one evaluation scheme, validates them against "
                "FedRAMP's pinned schemas, and keeps each as a file with a vdr_report record. Reads the grid, calls "
                "no external service and needs no credential."
            ),
        )

        # The KEV and EPSS analyzer (req-fedramp-20x-vdr-kev-epss, George Q201a, Q202d): writes `kev_epss`
        # likely-exploitability records, the fallback every other analyzer's record beats. Configurable: a boot record
        # or an operator declares both EPSS thresholds; none is seeded.
        from tap_plugin.fedramp_20x_vdr.actions.kev_epss_exploitability.action import KevEpssExploitabilityAction

        register_action(
            "kev_epss_exploitability",
            KevEpssExploitabilityAction,
            scope="fedramp_20x_vdr",
            name="FedRAMP 20x VDR KEV And EPSS Exploitability",
            description=(
                "Writes one likely-exploitability record (analyzer kev_epss) per open VDR exposure from its "
                "vulnerabilities' KEV and EPSS readings: likely exploitable on KEV, or at or above the EPSS threshold "
                "its reachability chooses. Writes no record where a reading is missing. Any other analyzer's record "
                "beats it. Schedule it after the exposure collector and before the methods. Reads the grid, calls no "
                "external service and needs no credential."
            ),
        )
