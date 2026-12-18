# fedramp-20x-vdr-tap

A TAP plugin (`fedramp_20x_vdr`) that holds the normalized FedRAMP 20x Vulnerability Detection and Response results of every evaluation method, what analyzers have concluded about each exposure's internet reachability and likely exploitability, FedRAMP's timeframe tables as data, and the deadlines they imply. Anything nothing has evaluated or analyzed reads as the worst case.

Read first: [`specs/spec-fedramp-20x-vdr-v0.md`](specs/spec-fedramp-20x-vdr-v0.md).

## What this plugin owns

- `vdr_exposure`: one vulnerability on one component (or one source package's binaries), in one container or on one host, under one owner. The unit every method evaluates.
- `vdr_evaluation`: one method's PAIN for one exposure, one per scheme. Unset or unbacked PAIN reads as N5.
- `network_reachability` and `likely_exploitability`: one analyzer's conclusion (a person, a tool, or the `kev_epss_exploitability` action) about an exposure, program, container or host. One rule resolves them per exposure; no record reads as reachable and likely exploitable.
- `vdr_timeframe`: 53 seeded rows, one per cell of FedRAMP's timeframe tables (VDR-TFR-PVR, VER-TFR-EVU, VER-TFR-MAV), each quoting the page cell it was read from.
- The `vdr_exposures` collector, the `kev_epss_exploitability` and `vdr_report` actions, and the deadline, incident and summary Searches.
- The kept-report pages at `/fedramp-20x-vdr/reports`: every report the `vdr_report` action kept, and one page per kind (VER-RPT-VDT, VER-RPT-AVI, VER-TFR-MRH) that reads the kept file as issued and summarizes it, plus one record in full.

## What lives elsewhere

- Findings, vulnerabilities, evidence, scanners and scan runs: [`compliance-core-tap`](https://github.com/unified-systems-com/compliance-core-tap). This plugin depends on it.
- The detection time (`first_detected_at`): compliance_core, tracked in Issue# 43 - compliance-core-tap.
- Date arithmetic in queries: Gryphon, tracked in Issue# 1064 - tap.
- Other pages and panels: the playground's.

## What is built, and what is not

The spec marks each requirement's status.

## Stand it up

The plugin is developed against a TAP session with the checkout installed editable:

    spawn-session.sh <label> --from 'git+https://github.com/unified-systems-com/fedramp-20x-vdr-tap@<tag>#ci' --dev-plugins fedramp_20x_vdr

Run its tests inside that session's `web` container, never on the host:

    scripts/dc exec web uv run python -m tap_plugins.validate_plugin tap_plugin/fedramp_20x_vdr --strict
    scripts/dc exec web uv run pytest --pyargs tap_plugin.fedramp_20x_vdr

Licensed under Apache-2.0.
