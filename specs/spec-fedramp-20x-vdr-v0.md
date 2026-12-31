# FedRAMP 20x VDR Plugin Specification

**`fedramp_20x_vdr` holds three things: the normalized PAIN result of every Vulnerability Detection and Response evaluation method, one per exposure (a finding in the container and owner it runs under) per method, so methods compare the way scanners do through `compliance_finding`; what analyzers (a person, a tool, or the plugin's own KEV and EPSS action) have concluded about whether an exposure is reachable from the internet and likely to be exploited; and the deadlines all of these imply. Anything that nothing has evaluated or analyzed reads as the worst case (likely exploitable, internet-reachable, PAIN N5), so an unevaluated exposure is visible as such and is never mistaken for a safe one.**

## Plugin Identity

| Row | Value |
| --- | --- |
| Slug | `fedramp_20x_vdr` |
| Display name | `TAP FedRAMP 20x VDR` |
| Description | The normalized, per-exposure FedRAMP 20x Vulnerability Detection and Response results (LEV, IRV, PAIN) of every evaluation method, the remediation timeframe tables as data, and the deadlines they imply. |
| Kind | Substrate for VDR methods and analyzers. It consumes `compliance_core` (findings, vulnerabilities, KEV and EPSS, evidence) and `computing_core` (where a finding runs). Method plugins write PAIN to it (`stackarmor_vdr`, `coalfire_vdr`). Analyzers, people among them, write reachability and exploitability records to it, as does its own `kev_epss_exploitability` action. The pages, products and emitters that show or send vulnerability posture (`regscale`) consume it. |

Default dimensions, one key for every node and edge the plugin ships:

| Key | Value | Why |
| --- | --- | --- |
| `fedramp.rule` | `vdr` | Names the FedRAMP rule family the object belongs to, so a filter can scope to VDR without naming a type. A future rule family from the same regime (the key-security-indicator family) takes its own value. The value is not the entity type. |
| `vdr.scheme` | the evaluation's `scheme` | Stamped on every `vdr_evaluation` and its `EVALUATES_EXPOSURE` edge, from the node's `scheme` column, so a filter or page can scope to one method (`stackarmor`, or another scheme's name) without reading the column. It is a copy for filtering, not the identity: the identity is the column (`req-fedramp-20x-vdr-evaluation-7`). Not stamped on timeframe rows. |

## Philosophy

FedRAMP's rules ask a provider to evaluate each detected vulnerability and then to act on a clock that depends on the answer. Most operators loading a new system have only part of what a full evaluation needs, often just a count of vulnerabilities per host. The plugin therefore works as a stair-step, a proof by contradiction. Every open exposure is read at the worst case until a method's backed PAIN or an analysis record says otherwise, which makes the mechanics, tables and pages work on the grid that already exists. The stair-step lives in the read rule, not in a stored row: Searches, the report and emitters start from the open exposures and join what exists, so an exposure no method or analyzer has reached is listed at the worst case and is never missing (George, Q200: "200 yes to all"). Each later step adds a record that contradicts one presumption for one exposure. Adding one never changes the model. The on-board worst-case method `vdr_max`, which wrote an all-null evaluation per exposure to serve as that roster, is removed (George, Q198: "198 yes to all").

**A normalized result layer.** Evaluating a vulnerability is a method, and there will be several: each brings its own house format (its weights, stamps and intermediate scores) and keeps it in its own plugin. This plugin is to evaluations what `compliance_core` is to scanners. It defines the one unit every method evaluates, the **exposure** (`req-fedramp-20x-vdr-exposure`), and the one shape every method's end result takes, the `vdr_evaluation` of that exposure under the method's scheme (`req-fedramp-20x-vdr-method`), so any two methods compare exposure by exposure. `stackarmor_vdr` is the first method meant for use (ruled by George, 2026-11-29), and `coalfire_vdr` the second.

**The three factors have three owners** (George, Q199 to Q202).
- **Reachability and exploitability are facts about where code runs and what is known of the vulnerability.** They are not a PAIN method's verdict. Each is recorded as analysis records (`req-fedramp-20x-vdr-reachability`, `-exploitability`), resolved once per exposure, and every method, Search and report reads the same answer.
- **KEV and EPSS are one analyzer among others.** The plugin's `kev_epss_exploitability` action reads them (`req-fedramp-20x-vdr-kev-epss`), so a person's or a tool's record, at any level, overrides them (Q202b).
- **A method owns PAIN, and only PAIN** (Q202c).

**The unit is the exposure, never collapsed.** An evaluation is about one vulnerability on one component, on one host or running in one container, under one owner: the row of the reach (`req-fedramp-20x-vdr-reach`). Several containers running one image are several exposures, and nothing reduces them to one per finding: reachability and potential impact are facts about where the code runs (ruled by George, 2026-11-29). A container is in one environment, so the environment is reached through the container and is not part of the key.

**One vulnerability per source package, not per binary.** George, Q197, 2026-12-17: "the whole point of this fix is to allow us to stop fanning out on vulnerabilities and not count findings on source packages", and on atc2's clarification "q197 a yes, b yes, c yes, d yes". This narrows the component part of the unit above and nothing else. The 2026-11-29 ruling was about containers and hosts, and they stay separate exposures exactly as before. What changes is the component: on one runner, under one owner, the installed binaries built from one source package are one exposure per vulnerability, keyed on that source's `package_stream`, wherever the grid states the source. Where it does not, each binary stays its own exposure and the row says why. Nothing is collapsed on a guess (`req-fedramp-20x-vdr-exposure-7` to `-10`).

**Null is the worst case.** An unset factor is treated as the worst case, and that is actionable: it appears as work to do. A flag leaves the worst case, in the **effective** sense that every Search uses, only through an analysis record, and PAIN only through a method's backed result. The stored fields are raw inputs, not answers: a PAIN without its method's backing can be stored (an edge cannot be checked when its node is written), and it is read as null by every shipped Search, so a page or Search that reads `vdr_evaluation` or the analysis records' booleans directly instead of through the shipped Searches and resolutions is non-conformant (`req-fedramp-20x-vdr-effective-7`). The worst-case value is computed where it is read and is never written into the factor, so a reader cannot mistake "no one has looked" for "someone concluded N5". This is the grid's three-state rule (`req-grid-node-observation`): null is unobserved, an empty value is observed-empty, and a concrete value is an observation.

**What the plugin deliberately does not do.** It does not judge anything about a vulnerability's published facts (CVSS, EPSS, KEV, SSVC live on `compliance_vulnerability` in compliance_core). It is not a scanner and mints no findings. It ships two kinds of page and no other: the kept VDR reports, read as issued (`req-fedramp-20x-vdr-page-reports`, `req-fedramp-20x-vdr-page-report-vdt`, `-avi`, `-mrh`, `-record`), and three pages over the open exposures, Severity By Age, Most Open Findings and Exceptions In The VDR Report (`req-fedramp-20x-vdr-page-severity-age`, `-page-open-findings`, `-page-exception-acceptance`). Neither kind rates anything: the exposure pages draw what a scheme's evaluations, the analysis records and compliance_core's exceptions already say.

**Provenance markers.**
- *Observed:* the FedRAMP pages `reference/vulnerability-detection-and-response`, `reference/vulnerability-evaluation-and-reporting` and `definitions` at `https://www.fedramp.gov/2026/`, read as raw HTML on 2026-10-16 (fetched with curl, tags stripped), including the four timeframe tables and the N0 to N5 definitions (changelog 2026-10-05). The `compliance_core` v0.7.1 spec and models, read on 2026-10-16.
- *Documented:* the CycloneDX 1.6 JSON schema for the vulnerability analysis states and justifications, read from the CycloneDX repository's master branch on 2026-10-16.
- *Observed (report action):* the FedRAMP CR26 JSON schemas of 2026-06-24 and the vdr-migration FAQ, read 2026-11-24; the CARES action spec at tap main (`tap_cares/specs/spec-tap-cares-action.md`, re-read 2026-12-05); `tap_grid.history.timeline`, which reads one subject.
- *Observed (host group consolidation):* VER-EVA-GRV and VDR-CSO-SIR at `https://www.fedramp.gov/2026/`, and RFC-0012 at `https://www.fedramp.gov/rfcs/0012/`, read on 2026-12-19; the `computing_core` v0.16.4 spec, `host_group` model and `MEMBER_OF_HOST_GROUP` edge, read the same day.
- *Designed:* everything else in this document. Nothing in the report requirements has been built or run.

## Goals

| # | Name | Description |
| --- | --- | --- |
| 1 | Worst Case By Default | Every open exposure reads as the worst case until something says otherwise; one nothing has reached is listed, never missing. |
| 2 | Analysis Lowers | A flag reads as anything but the worst case only through an analysis record; PAIN only through a method's backed result. |
| 3 | Tables As Data | FedRAMP's timeframe tables are seeded rows that cite their rule, not constants in code. |
| 4 | Computed Deadlines | Deadlines and overdue flags are computed from first detection and the seeded rows, never stored. |
| 5 | Additive Stages | Adding an analysis record or a method's result in a later stage adds a node; it adds no migration and rewrites no other node. |
| 6 | Comparable Methods | Every method writes the same result shape for the same exposures, so any two methods compare row for row. |

## Requirements

| RID | Name | Status | Notes |
| --- | --- | :---: | --- |
| req-fedramp-20x-vdr-exposure | [Exposure](#exposure) | Implemented | `vdr_exposure`, one per reach row: a finding on a component, on a host or in a container, under an owner; its edges to each; open or closed. Where the grid states a binary's source package, one per vulnerability per source package on a runner under an owner instead (Q197). |
| req-fedramp-20x-vdr-exposure-collector | [Exposure Collector](#exposure-collector) | Implemented | One derived collector that keeps the exposures equal to the reach: mints new rows, closes vanished ones, reopens returned ones. |
| req-fedramp-20x-vdr-supersession | [Supersession](#supersession) | Implemented | An exposure that closes while its finding is still open under another open exposure was replaced, not remediated: it is marked `SUPERSEDED_BY_EXPOSURE`, left out of the reports, and the exposure that replaced it keeps the clock (Issue# 128 - fedramp-20x-vdr-tap). An exposure that closed because its finding was deleted or lost its vulnerability is left out too, with a reason (Q456), and an exposure takes the evaluation time of any exposure that held its finding before it (Q457). |
| req-fedramp-20x-vdr-evaluation | [Evaluation](#evaluation) | In Development | `vdr_evaluation`, one per exposure per scheme, PAIN null by default; the `EVALUATES_EXPOSURE` edge. Was one per finding per scheme. Carries PAIN only since Q202c. |
| req-fedramp-20x-vdr-method | [Method Results](#method-results) | Implemented | The contract for a method plugin: it writes its scheme's evaluations, sets PAIN only (Q202c), and backs it with `CITES_INPUT` edges to its inputs and, for its documented defaults, the `method_defaults` column. |
| req-fedramp-20x-vdr-reachability | [Network Reachability](#network-reachability) | Implemented | `network_reachability` keyed by `(analyzer, analyzer_key)`; one target edge of four levels; the resolution: most specific decides, reachable wins among peers, none is reachable. Q199, Q201c, Q201d. |
| req-fedramp-20x-vdr-exploitability | [Likely Exploitability](#likely-exploitability) | Implemented | `likely_exploitability`, the sibling; a `kev_epss` record counts only when no other analyzer's record covers the exposure at any level. Q199d, Q201b, Q201f, Q202b. |
| req-fedramp-20x-vdr-kev-epss | [KEV And EPSS Exploitability](#kev-and-epss-exploitability) | In Development | The CARES action `kev_epss_exploitability`, analyzer `kev_epss`: one exposure-level exploitability record per open exposure with readings, from KEV and from EPSS against a threshold chosen by resolved reachability; both thresholds from its run configuration; no record when a missing reading could change the answer; one configuration per grid. Q201a, Q202a, Q202d, Q217. |
| req-fedramp-20x-vdr-reach-container-host | [Container Host Level](#network-reachability) | Backlog | A fifth analysis level for a container's own host. Not on the exposure today. |
| req-fedramp-20x-vdr-evidence | [Evidence For A Factor](#evidence-for-a-factor) | Retired | Replaced by `-reachability` and `-exploitability` (Q199, Q201d). `CITES_FACTOR_EVIDENCE`, `data/evidence_basis.json` and its schema are removed. |
| req-fedramp-20x-vdr-timeframe | [Timeframe Rows](#timeframe-rows) | Implemented | `vdr_timeframe` and the seeded rows of the PVR tables, the evaluation deadlines and the acceptance limit. |
| req-fedramp-20x-vdr-effective | [Worst-Case Semantics](#worst-case-semantics) | Proposed | What an unset factor and an unset class mean; computed, never stored. |
| req-fedramp-20x-vdr-collector | [VDR-Max Collector](#vdr-max-collector) | Retired | Removed outright, with no deprecation release (George, Q198d). The open exposures are the roster now (Q200). Pre-users: the grid is reloaded. |
| req-fedramp-20x-vdr-chunked-write | [Chunked Write](#chunked-write) | Implemented | The exposure collector and the `kev_epss_exploitability` action write a run in bounded batches, one GRIFT document each, so a large grid never exhausts Postgres's lock table; closes go last. |
| req-fedramp-20x-vdr-coverage-snapshot | [Coverage Snapshot Collector](#coverage-snapshot-collector) | Implemented | One derived collector, a subclass of compliance_core's `SearchSnapshotCollector`, that records the classification-mapping summary hourly as a `compliance_search_snapshot`. |
| req-fedramp-20x-vdr-reach | [Finding Reach](#finding-reach) | Implemented | The owner of each open finding on the host it was found on (its program by the `RUNS_PACKAGE` closure, else its container, else the host) and the programs involved, with the fail-safe reduction of profiles. Importable and a `module` Search runner; computed on read; reads no profile. |
| req-fedramp-20x-vdr-vex | [Vendor VEX Statements](#vendor-vex-statements) | Implemented | Each reach row cites the current vendor VEX statements for its host's package stream; a statement marks and cites, and changes no disposition. A fixed statement's `binary_packages` joins a binary to its source's stream. Q30, Q39, Q197. |
| req-fedramp-20x-vdr-pain | [PAIN Levels And Deadlines](#pain-levels-and-deadlines) | Implemented | The ordered levels N1 to N5, the exposure column and `deadline_hours` from the timeframe rows, for any method plugin that supplies a level. |
| req-fedramp-20x-vdr-deadlines | [Deadlines](#deadlines) | Implemented | Evaluation deadline, remediation deadline, overdue and acceptance flags as Searches. Needs `first_detected_at` (Issue# 43 - compliance-core-tap, v0.8.4); the runner does the date arithmetic. |
| req-fedramp-20x-vdr-incidents | [Reportable Incidents](#reportable-incidents) | Implemented | The internet-reachable and non-internet-reachable incident rules as Searches. Ship condition: each is one Search that applies the backing test itself (`-incidents-6`). |
| req-fedramp-20x-vdr-summary | [Summary Counts](#summary-counts) | Implemented | The `vdr-summary` `module` Search runner: the counts of the deadline and incident Searches for one named scheme, over every open exposure, for cards and charts. |
| req-fedramp-20x-vdr-report-action | [Report Action](#report-action) | Implemented | The CARES action `vdr_report`: configuration, one run, history behind one function, the cut-down self-test, a measured deadline. |
| req-fedramp-20x-vdr-report | [Report Documents](#report-documents) | In Development | `vdr_report`, run-minted, one per kept document and the format record of its file. Promoted from Backlog. |
| req-fedramp-20x-vdr-schemas | [Pinned Schemas](#pinned-schemas) | In Development | FedRAMP's schemas vendored and pinned; every document validated offline, formats checked, before anything is kept. |
| req-fedramp-20x-vdr-mapping | [Document Field Mapping](#document-field-mapping) | In Development | Every document field from grid facts, one record per exposure; disposition, accepted, overdue, PAIN reductions from history. Absorbs Accepted Vulnerability Record. |
| req-fedramp-20x-vdr-period | [Period Chain](#period-chain) | Implemented | Periods chain per FedRAMP ID, scheme and kind across configurations, guarded by a versioned chain node; empty periods reported. |
| req-fedramp-20x-vdr-class-explicit | [Explicit Class](#explicit-class) | Proposed | No default class anywhere: the action's configuration names it and the shipped Searches require it; timeframe rows re-read before shipping. |
| req-fedramp-20x-vdr-page-reports | [Reports Page](#reports-page) | Implemented | The kept reports, newest first, one row per run with its three kinds side by side, each linking to its page; the period-chain issues below them. |
| req-fedramp-20x-vdr-report-read | [Reading A Kept Report](#reading-a-kept-report) | Implemented | A report page reads the kept file as issued, through the file store, and refuses one it cannot read as issued (unknown kind or schema, no file or two, a digest or size that disagrees, not JSON, no record arrays). Not re-validated on read: the bytes passed the write gate and their digest and size are checked (George, Q255 a, amending Q249b); no cache. |
| req-fedramp-20x-vdr-page-report-vdt | [Report Pages](#report-pages) | Implemented | One Vulnerability Detail Report as issued: header, summary cards, four charts, every record. |
| req-fedramp-20x-vdr-page-report-avi | [Accepted Vulnerability Info Page](#accepted-vulnerability-info-page) | Implemented | One Accepted Vulnerability Info report as issued: header, cards, two charts, every record with its rationale. |
| req-fedramp-20x-vdr-page-report-mrh | [Historical Activity Page](#historical-activity-page) | Implemented | One Historical VER Activity snapshot as issued: header, cards, three charts, the active and the accepted records. |
| req-fedramp-20x-vdr-page-report-record | [Record Page](#record-page) | Implemented | One record of a kept report in full, with its PAIN reductions and a link back to its report. |
| req-fedramp-20x-vdr-page-report | [Report Page](#report-page) | Retired | The monospace JSON page (Q121) is replaced by the three summarizing pages and the record page; the download is the kept bytes (George, 2026-12-18). |
| req-fedramp-20x-vdr-page-view-mode | [Exposure Page Selectors](#exposure-page-selectors) | Implemented | `scheme` is chosen in the page address and is otherwise the first scheme by name on the grid; `fedramp_class` has no default and only Severity By Age reads it; `deviations` is `show` or `hide`; one html panel states what the page reads and links to every other choice, with no JavaScript; the data runners return every row. | Owner rulings 2026-12-18 (Q246a, c) and 2026-12-27 (Issue# 144). |
| req-fedramp-20x-vdr-page-severity-age | [Severity By Age Page](#severity-by-age-page) | Implemented | `/vdr/severity-by-age`: open exposures by age in days against PAIN level, each level's deadline band for the class, each point toned by its own deadline; exposures covered by an exception hidden on request. | Owner rulings 2026-12-18 (Q241a, c; Q246b, d). No one has seen the chart draw: see Design. |
| req-fedramp-20x-vdr-page-open-findings | [Most Open Findings Page](#most-open-findings-page) | Implemented | `/vdr/most-open-findings`: components ranked by open exposures, stacked by PAIN level, with owner kind as a column and a link to the component. | Owner rulings 2026-12-18 (Q241b, c). No one has seen the chart draw: see Design. |
| req-fedramp-20x-vdr-page-exception-acceptance | [Exceptions In The VDR Report Page](#exceptions-in-the-vdr-report-page) | Implemented | `/vdr/exceptions`: each exception that covers an open exposure whole, whether the report counts it as an accepted vulnerability and how many exposures it covers, linking to compliance_core's exception profile, with two of compliance_core's register panels beside it. | Owner rulings 2026-12-18 (Q247b, Q257a). |
| req-fedramp-20x-vdr-report-upload | [Reading A Kept Report](#reading-a-kept-report) | Backlog | Summarizing a report file that TAP did not keep (an agency's or assessor's copy), uploaded or fetched. Not in v1 (George, 2026-12-18): the documents name no schema of their own, so the uploader would declare the kind. |
| req-fedramp-20x-vdr-nongoals | [v0 Non-Goals](#v0-non-goals) | Proposed | What v0 does not build. |
| req-fedramp-20x-vdr-grouping | [Host Group Consolidation](#host-group-consolidation) | Implemented | Optional: a pass at the end of report generation that writes the duplicate records of each `computing_core__host_group` the report configuration names as one record per status (VER-EVA-GRV). Nothing upstream of the report changes. Off when the configuration names none. Adds a required report setting: a breaking change (Issue# 140 - fedramp-20x-vdr-tap). |
| req-fedramp-20x-vdr-false-positive | [False Positive](#v0-non-goals) | Backlog | Disposition of findings evaluated as false positives (VER-EVA-EFP). |
| req-fedramp-20x-vdr-failures | [Failures Are Vulnerabilities](#v0-non-goals) | Backlog | Detection-process failures treated as vulnerabilities (VDR-CSO-FAV). |
| req-fedramp-20x-vdr-cadence | [Detection Cadence](#v0-non-goals) | Backlog | The scan-frequency rules (VDR-TFR-PDD, -PCD, -PSD, -MVX). |
| req-fedramp-20x-vdr-low-pain | [N0 And N1 Timeframes](#v0-non-goals) | Backlog | No published timeframe exists for PAIN N0 or N1; waits on FedRAMP. |
| req-fedramp-20x-vdr-reach-direct | [Direct Reachability](#network-reachability) | Backlog | An analyzer that writes `network_reachability` records from the network surface (public routes, listeners, protocol), the direct branch of the reachability model. |
| req-fedramp-20x-vdr-vex-fixed-version | [Fixed Version Compare](#vendor-vex-statements) | Backlog | A `fixed` statement with its fixed source version, compared with the installed source version, marks the row remediated. Waits on Issue# 77 - vuln-mosaic-tap (Q39b option b). |
| req-fedramp-20x-vdr-reach-shipped | [Shipped Libraries](#finding-reach) | Backlog | Following `SHIPS_LIBRARY` from a package to the programs that load a library it ships. |
| req-fedramp-20x-vdr-class | [Class Node](#v0-non-goals) | Backlog | Replaces the v0 default class with a node that records the class. |
| req-fedramp-20x-vdr-max-plugin | [VDR-Max As A Method Plugin](#vdr-max-collector) | Retired | Removed, not moved (Q198d). |
| req-fedramp-20x-vdr-pain-mitigation | [Mitigation Lowers PAIN](#v0-non-goals) | Backlog | A mitigation or a person lowers an exposure's PAIN through an input the method reads and cites, never through a PAIN node in the base (Q200). Shared with `req-stackarmor-vdr-mitigation` and `req-coalfire-vdr-reduction`. A fully mitigated disposition by PAIN returns with it. |
| req-fedramp-20x-vdr-method-auth | [Authenticated Method Writes](#method-results) | Backlog | A method's evaluation counts only when the grid can show the registered method's collector wrote it, not only that its strings match; needs a writer identity GRIFT does not record today. |
| req-fedramp-20x-vdr-compare | [Method Comparison](#method-results) | Backlog | A Search over two schemes, exposure by exposure. Methods compare on their factors; a deadline also depends on the system's class, which is a Search input and is never stored on an evaluation, so a comparison of deadlines passes one class to both. |
| req-fedramp-20x-vdr-partial | [Partly Evaluated Lookups](#v0-non-goals) | Backlog | Exact deadlines for evaluations with some factors set (v0 shows the worst-case bound); needs a per-finding lookup with a null default in Gryphon. |
| req-fedramp-20x-vdr-fetch | [Programmatic Fetch](#v0-non-goals) | Backlog | Serving kept reports to parties outside the instance (FRR-ADS-TC-03); waits on a consumer and the receiver and OAuth work in core. |
| req-fedramp-20x-vdr-next-reduction | [Projected Next Reduction](#document-field-mapping) | Backlog | VER-RPT-VDT's projected next PAIN reduction; nothing records a planned mitigation yet. |
| req-fedramp-20x-vdr-likely-overdue | [Likely Overdue](#document-field-mapping) | Backlog | VER-RPT-VDT's "likely to become overdue"; v0 reports overdue only once past due. |

### Exposure
----
RID: `req-fedramp-20x-vdr-exposure`

Status: `Implemented`

An exposure is what a VDR evaluation is about: one vulnerability finding, on one component, on one host or running in one container, under one owner. It is the reach row (`req-fedramp-20x-vdr-reach`) kept as a node, so every method evaluates the same set and two methods' results meet on the same node. It is an environment fact, not a judgement, so it belongs to the substrate and no method writes it.

#### Implementation

Entity type `fedramp_20x_vdr__vdr_exposure`. Default dimensions `{"fedramp.rule": "vdr"}`.

| field | meaning |
| --- | --- |
| `finding_source`, `finding_source_key` | The finding's `source` and `source_key`, copied verbatim. Required. On a source exposure (below), the findings' shared `source` and the vulnerability's `vuln_id` (compliance_core keys `compliance_vulnerability` by it). |
| `component_ref` | The component the finding is on (the reach row's carrier: a package or a library), as a node reference. `""` when the finding has no carrier (observed-empty). On a source exposure, the reference of the source's `computing_core__package_stream`. |
| `owner_kind` | `program`, `container`, `host` or `none`, from the reach row. |
| `owner_ref` | The owner as a node reference: the program, the container, or the host; `""` for `none`. |
| `container_ref` | The container as a node reference, carried for a program owner too; `""` when the reach row has none. |
| `status` | `open` while the reach holds the row, `closed` after it stops (the finding resolved, the container or the ownership gone). |
| `opened_at` | `format: date-time`, required. When the exposure was minted or last reopened, set by the exposure collector. A method's evaluation counts only if it was made at or after it (`req-fedramp-20x-vdr-method-3`), and an exposure-level analysis record only if it was made at or after it (`req-fedramp-20x-vdr-reachability-6`). |

`NATURAL_KEY = ("finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref")`. The key rests only on columns the node carries (`req-grid-entity-natural-key`). A **node reference** is the referenced node's entity type and natural key, written canonically: `json.dumps({"type": <entity_type>, "key": {<field>: <value>, ...}}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`, so the same node gives the same string on every grid. A container is whatever node runs an image (`RUNS_IMAGE`), of any type, which is why the reference carries the type. A component, owner or container of a type that declares no natural key cannot be referenced and is never keyed by an id. The row is kept and degrades instead: an unreferenceable owner or container makes it an `owner_kind` `none` exposure with those references `""`, and an unreferenceable component sets `component_ref` `""`, so the finding stays visible at the worst case. Each degradation is counted in the run's warning with the type named. Two rows of one finding that degrade to the same key are one exposure: a loss of precision the warning names, never a hidden one, and remedied by declaring the type's natural key in the plugin that owns it, not by keying on an id. A program is referenceable: `computing_core` keys `program` by `(runs_on, program_name, path, entry)`, where `runs_on` is the reference of the node that runs it in this same canonical form (George, Q151, 2026-11-29; unified-systems-com/computing-core-tap#117), so a program owner is an `owner_kind` `program` exposure with its `OWNED_BY_PROGRAM` edge. A host owner (`req-fedramp-20x-vdr-reach-17`) is an `owner_kind` `host` exposure whose `owner_ref` is the host's reference (`computing_core` keys `host` by its host type and `stable_id`) and whose `container_ref` is `""`; the key's fields are unchanged and `host` is a new value of `owner_kind` (`req-fedramp-20x-vdr-exposure-6`). Before that release a program declared no key and every program owner degraded to `none`; the plugin's `computing_core` floor moves to the release that ships the key. Display name: the finding's `source_key` (a source exposure's `vuln_id`), then ` on ` and the container's name, or the owner's name (a program or a host) when there is no container.

**Source exposure** (George, Q197, 2026-12-17, ruled above under Philosophy). A reach row whose source package the grid states (its `source_stream`, `req-fedramp-20x-vdr-exposure-8`) is not keyed on its finding and binary. Its key is `(finding source, the vulnerability's vuln_id, the source stream's reference, owner_kind, owner_ref, container_ref)`, where the stream's reference is `node_ref("computing_core__package_stream", {ecosystem, distro, repository, name})`. That is the same string the stream node gives when it is on the grid, and it is computed from the key, so the node need not be. Every reach row of every finding of that source and vulnerability, on that runner under that owner, is therefore one exposure. In the issue's scenario (CVE-2099-0010 reported against `widget` and against `widget-tools` on one host, both built from source `widget`) that is one exposure keyed on the `widget` stream, where it was two. The parts of the key are unchanged, so an evaluation, the report's `providerTrackingId` and `regscale`'s `external_id` need no change. A source exposure's key cannot equal a binary's, because its `component_ref` names a stream and a binary's names a package, a library or nothing.

What stays apart, by the key:
- **Hosts and containers.** Two hosts are two exposures, as before (`-exposure-10`).
- **Owners.** On one host, a binary a program owns (`req-fedramp-20x-vdr-reach-2`) and a binary of the same source the host owns are two exposures. Each owner is a different reach, as before.
- **Finding sources.** Two scanners that report one source's vulnerability on one host give two exposures. The key keeps `finding_source`, as it did for one binary seen by two scanners.

**How a source exposure names its binaries** (`-exposure-10`). On the graph, it has an `AFFECTS_COMPONENT` edge to each binary package it covers and an `EXPOSES_COMPLIANCE_FINDING` edge to each finding. A binary or finding that joins later (a second binary of the source found on the runner) gets its edge on the next exposure run. A binary or finding that leaves for another open exposure (its source stopped being known while the rest of the source's binaries stay) loses its edge on the next run, so no finding is counted in two open exposures. An edge to a finding that has since resolved is kept, as history. On the rows a method reads (`open_exposure_rows`), it is `source: true`, with `binaries`, the `{id, name, version}` of each package carrier, sorted by name and version, and `finding_ids`, every finding it stands for (`finding_id` is the smallest). It also has `members`, the `finding_id`, `component_id`, `owner_kind`, `owner_id`, `container_id` and `host_id` of each reach row, so a Search that lists reach rows finds each row's exposure. `component_id` and `component` are null, since the rows disagree. The FedRAMP documents name no component (`req-fedramp-20x-vdr-mapping`, VER-RPT-NID), so the binaries are not written into them.

**What a source exposure is in the report and the clocks.** It is open while any of its findings is open. Its detection is the earliest `first_detected_at` among them, so its clock starts with the first binary seen, the worst case. It is `withdrawn` only when the finding that left open last went straight to `withdrawn`. An exception is in force for it only when it covers every one of its findings still open, so an exception on one binary's finding never settles the source's exposure.

**What re-keys an exposure.** Whether a row's source is known can change between runs: a `DERIVES_FROM_SOURCE_PACKAGE` edge lands, or a `fixed` statement naming the binary arrives or is withdrawn. The row's exposure is then a different key. So is the exposure of a host whose operating system node arrives, since the stream cannot be named without it. The exposure collector opens the new one and closes the old one, and the old one is **superseded**, never remediated (`req-fedramp-20x-vdr-supersession`): nothing was fixed. No rating, LEV or IRV of the old one carries over; the time its evaluation was complete and its PAIN reductions do. This is the one way a vendor statement changes an exposure (`req-fedramp-20x-vdr-vex`, `vex-10`).

Edges, each with the plain identity and the default dimension: `EXPOSES_COMPLIANCE_FINDING` to the finding (to each finding, on a source exposure); `AFFECTS_COMPONENT` to the component (open target: package or library; to each binary, on a source exposure); `RUNS_IN_CONTAINER` to the container (open target); `OWNED_BY_PROGRAM` to the program when `owner_kind` is `program`; `OWNED_BY_HOST` to the host when `owner_kind` is `host`. A container owner is the `RUNS_IN_CONTAINER` target and gets no second edge. `SUPERSEDED_BY_EXPOSURE` runs from a closed exposure to each exposure that replaced it (`req-fedramp-20x-vdr-supersession`); it is a reference, not containment, and carries no properties.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-exposure-1 | One Per Reach Row | Implemented | Every reach row whose nodes can be referenced and whose source is not known is one exposure. A finding in an image run by three containers is three exposures, and nothing is merged across containers or hosts. Rows with a known source are merged only as `-exposure-7` says. | Ruled by George, 2026-11-29. Narrowed for the component by George, Q197, 2026-12-17. |
| req-fedramp-20x-vdr-exposure-2 | Keyed By References | Implemented | `vdr_exposure` declares the key above; the reference of a node is the canonical JSON of its type and natural key, and two grids holding the same nodes give the same keys. | |
| req-fedramp-20x-vdr-exposure-3 | Edges Name What It Is About | Implemented | Every exposure has an `EXPOSES_COMPLIANCE_FINDING` edge (one to each of its findings), an `AFFECTS_COMPONENT` edge when `component_ref` is set (one to each binary, on a source exposure), a `RUNS_IN_CONTAINER` edge when `container_ref` is set, an `OWNED_BY_PROGRAM` edge exactly when `owner_kind` is `program`, and an `OWNED_BY_HOST` edge exactly when `owner_kind` is `host`. | `OWNED_BY_HOST` added for SAV-1 (fedramp-20x-vdr-tap#68). One edge each for a source exposure: Q197. |
| req-fedramp-20x-vdr-exposure-4 | Unreferenceable Degrades, Never Disappears | Implemented | A reach row naming a node whose type declares no natural key still produces an exposure, with that reference `""` (an owner or container then makes it `owner_kind` `none`), and the run's warning counts it with the type named; every open linked finding has at least one open exposure. Degraded rows of one finding that share a key are one exposure, and the warning says so. | Never keyed by an entity id. Found in review of PR# 47. |
| req-fedramp-20x-vdr-exposure-5 | Status Is Open Or Closed | Implemented | `status` is `open` or `closed`; any other value is refused. | |
| req-fedramp-20x-vdr-exposure-6 | A Host Owns An Exposure | Implemented | A reach row with `owner_kind` `host` is an exposure with `owner_kind` `host`, `owner_ref` the host's reference and `container_ref` `""`; two findings on two hosts that share one package node are two exposures, one per host they were found on. The evaluation's `owner_kind` accepts `host` too. | SAV-1 (fedramp-20x-vdr-tap#68). The key changes before #40 is built: George chose option a of atc2 Q10 ("reach and the exposure key change first; fedramp #40 is built after"), 2026-12-10, recorded in `handoffs/2026-12-10-stackarmor-vdr/RULING.md`. Pre-users: a grid's exposures are rebuilt by the next exposure run, never backfilled. |
| req-fedramp-20x-vdr-exposure-7 | One Exposure Per Source Package | Implemented | Issue scenario: CVE-2099-0010 open on one host against `widget` and against `widget-tools`, each a separate finding. A current `fixed` statement for CVE-2099-0010 on stream `{rpm, amzn2023, core, widget}` has `binary_packages` `["widget", "widget-tools"]`. That is one open exposure, keyed `(finding source, "CVE-2099-0010", the widget stream's reference, host, the host's reference, "")`, with an `EXPOSES_COMPLIANCE_FINDING` edge to both findings and an `AFFECTS_COMPONENT` edge to both packages. A second run with nothing changed emits nothing. | George, Q197 (b), 2026-12-17. Issue# 105 - vuln-mosaic-tap (VM-10). Pre-users: the field grid is reloaded, not migrated (Q197 d). |
| req-fedramp-20x-vdr-exposure-8 | Collapse Only On A Known Source | Implemented | A row's source is known (`source_stream` set, `source_route` naming how) exactly when the row has a package carrier on a host with one distro token, and either the package draws `DERIVES_FROM_SOURCE_PACKAGE` to one source name (`derives_from_source`), or a current `fixed` statement for the row's vulnerability, on that token and the package's ecosystem and repository, names the package in `binary_packages` (`fixed_statement_binaries`). With the edge route alone (two binaries, each drawn to source `widget`, no statement), the two rows are one exposure keyed on the `widget` stream. | George, Q197 (c), 2026-12-17. |
| req-fedramp-20x-vdr-exposure-9 | Not Collapsed Says Why | Implemented | A row whose source is not known keeps its own exposure, keyed on its finding and binary as before, and carries `source_unknown_reason`: any `vex_unjoined_reason` value, or `binary_ambiguous` (two sources' current fixed statements for the row's vulnerability name the package), `source_conflict` (its one source by edge is not the source whose fixed statement names it), or `no_source` (no edge, and no current fixed statement names it). Tests: two sources' statements naming `widget-tools` give two exposures and `binary_ambiguous`; two source names by edge give `source_ambiguous`; a package with neither route gives `no_source`; each reason shows on the reach row and on `open_exposure_rows`. A `withdrawn` or non-`fixed` statement names nothing. | George, Q197 (c), 2026-12-17: never collapse on a guess. An open vocabulary: a reader treats any other value as a reason it does not know. |
| req-fedramp-20x-vdr-exposure-10 | Hosts Stay Apart, Binaries Are Named | Implemented | The issue's scenario on two hosts is two exposures, one per host. A source exposure's `open_exposure_rows` row has `source` true, `binaries` listing each package's `{id, name, version}`, `finding_ids` both findings, and `members` one entry per reach row. A third binary of the source found later on the same host joins the held exposure: the next run adds its edges, mints nothing and closes nothing. | George, Q197 (b), 2026-12-17; atc2's reading that hosts and containers stay separate exposures exactly as before. |

### Exposure Collector
----
RID: `req-fedramp-20x-vdr-exposure-collector`

Status: `Implemented`

The exposures must equal the reach, run after run, or two methods would evaluate different sets. One derived collector keeps them equal.

#### Implementation

A `tap_cares` collector (`tap_plugin/fedramp_20x_vdr/collectors/vdr_exposures/collector.py`, registered as `vdr_exposures` under scope `fedramp_20x_vdr`) that calls `reach_rows` for every open, vulnerability-linked finding, reads the natural keys of the nodes the rows name, and compares the result with the exposures held. In one GRIFT batch it writes each new exposure as `open` with its edges and `opened_at` the run time, each held `open` exposure the reach no longer has as `closed`, and each held `closed` exposure the reach has again as `open` with a new `opened_at`. It sends nothing for an exposure whose status is already right, so a second run with nothing changed emits nothing. **It closes only on positive evidence.** It reads the open, vulnerability-linked findings itself, apart from the reach, and closes an exposure only when its finding is no longer in that set and a direct read of that one finding confirms it (resolved, tombstoned, or without its vulnerability edge), or when the reach returned rows for its finding, none of them is this exposure, and a second reach read scoped to that one finding (`entity_id`) confirms it. Every finding in the set has at least one reach row (a finding with no owner yields a `none` row), so a finding in the set with no rows means the reads disagree: the run records `INCONSISTENT_READ`, fails and submits nothing. A read that raises fails the run likewise. An empty or failed read can therefore never close an exposure, and a closed exposure is what an emitter reports as remediated unless it is superseded (`req-fedramp-20x-vdr-supersession`): a close made while one of the exposure's own findings is still in the open linked set carries a `SUPERSEDED_BY_EXPOSURE` edge to each exposure the reach has for that finding, in the same batch as the close. A source exposure (`req-fedramp-20x-vdr-exposure-7`) stands for every finding of its source and vulnerability on its runner, so its evidence is read over them: it closes only when no finding in the open linked set has its `finding_source` and concerns a vulnerability whose `vuln_id` is its `finding_source_key`, and a direct read finds no open finding of that source linked to that vulnerability; or when every such finding has reach rows, none of them is this exposure, and a second reach read scoped to each finding agrees. A held exposure the reach still has, and that lacks an `EXPOSES_COMPLIANCE_FINDING` edge to one of its findings or an `AFFECTS_COMPONENT` edge to one of its binaries, gets the missing edge, sent by the exposure's id after every new and reopened exposure; an edge already held is not sent again, so a second run with nothing changed still emits nothing. The run counts the edges it added (`edges_added`). An edge a held exposure has to a finding or binary that is no longer its own and is now another open exposure's is deleted, after every other write (`edges_moved`). It is the only writer of `vdr_exposure`, so replacing a node under its key loses nothing. It needs no credential and makes no external call. Methods read the open exposures; an exposure minted after a method's run is evaluated on that method's next run, and the instance schedules the exposure collector before the methods.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-exposure-collector-1 | Equals The Reach | Implemented | After one run the open exposures are exactly the reach rows, keyed as `-exposure-4` says for any that degrade. | |
| req-fedramp-20x-vdr-exposure-collector-2 | Idempotent | Implemented | A second run with nothing changed emits nothing. | |
| req-fedramp-20x-vdr-exposure-collector-3 | Vanished Is Closed | Implemented | When a finding resolves, or the container stops running the image, its exposures become `closed` on the next run, keep their key and edges, and are not deleted. A `withdrawn` finding closes them the same way. | An emitter reads `closed` as remediated unless the finding is `withdrawn` (`req-fedramp-20x-vdr-mapping-16`) the exposure is superseded (`req-fedramp-20x-vdr-supersession`): a container that stops while another runs the same image is superseded; or its finding is gone, deleted or without its vulnerability (`req-fedramp-20x-vdr-supersession-9`). |
| req-fedramp-20x-vdr-exposure-collector-4 | Returned Is Reopened | Implemented | A closed exposure whose row is in the reach again becomes `open` with `opened_at` the run time; no second node is minted. | |
| req-fedramp-20x-vdr-exposure-collector-5 | Writes Through GRIFT | Implemented | One batch per run; the run aborts on rejection. | |
| req-fedramp-20x-vdr-exposure-collector-7 | A Source Exposure Closes On Every Finding | Implemented | A source exposure closes when the last of its findings resolves, and not while one is still open. When one finding of two resolves, the exposure stays open, keeps its key, and sends nothing. When a binary's source stops being known (its fixed statement is withdrawn), the source exposure closes and the binaries' own exposures open. When one binary's source stops being known while another's stays (the statement's `binary_packages` shrinks), that binary gets its own exposure and the source exposure loses that finding's and binary's edges (`edges_moved`), so the finding is reported once. A finding that joins a held source exposure gets its edges on the next run; nothing is minted or closed for it. | Q197. |
| req-fedramp-20x-vdr-exposure-collector-6 | Closes Only On Evidence | Implemented | An exposure is closed only when its finding left the open linked set and a direct read of that finding confirms it, or the reach has rows for its finding and not this one and a second reach read scoped to that finding agrees; an open linked finding with no reach row, a second read that disagrees with the first, or a read that raises records `INCONSISTENT_READ`, fails the run and submits nothing. Tests: a reach stubbed to return nothing closes nothing; an open-finding read stubbed to return nothing closes nothing while the findings are still open; a first read missing one of a finding's rows that the second read has closes nothing. A reopened exposure is sent open again by an emitter. | Mirrors `collector-7`. Found in review of PR# 47: closed is read as remediated. |

### Supersession
----
RID: `req-fedramp-20x-vdr-supersession`

Status: `Implemented`

An exposure's identity is its finding, its component, its owner and its container. When one of those changes for a finding that is still open, the collector opens an exposure under the new identity and closes the old one. The same happens when a container stops while another container still runs the same vulnerable image. Until v0.6.2 the report called every closed exposure remediated, so it told FedRAMP that a vulnerability was fixed when nothing was (Issue# 128 - fedramp-20x-vdr-tap). George ruled the fix on 2026-12-18 (atc2 Q263 and Q264, "yes to all").

#### Implementation

**The rule.** An exposure is **superseded** when, at the moment it closed, at least one of its findings was still open and another open exposure exposed that finding. Those exposures are its **successors**. The rule looks at the finding, not at which part of the key changed, so a change of component, owner or container is covered alike, and so is a container that stops while another runs the image (Q263c). It is judged at the moment of closing, so it does not change later: when the finding is at last fixed, only the successor is remediated, once.

**How it is stored** (Q263b). A `SUPERSEDED_BY_EXPOSURE` edge runs from the closed exposure to each successor (`edges/SUPERSEDED_BY_EXPOSURE__fedramp_20x_vdr.edge.json`: both ends `vdr_exposure`, plain identity, no properties). The exposure collector is its only writer:

- *With the close.* A closing exposure's own findings are the ones it has an `EXPOSES_COMPLIANCE_FINDING` edge to. For each that is still in the open linked set, the exposures the reach has for it are the successors. The edges are sent in the same group as the close, so they commit together; each names its successor by natural key (`to_key`), which resolves because every opening is written before any close (`req-fedramp-20x-vdr-chunked-write`). A close whose own findings have all left the set gets no edge and reads as remediated or withdrawn, as before.
- *On reopening.* An open exposure is not superseded. Each run removes every `SUPERSEDED_BY_EXPOSURE` edge that describes an earlier close of an exposure that is open, or reopens in that run (`superseded_marks_removed`), so a reopened exposure's next close is judged afresh. An exposure that is open and closes in the run is included, keeping only the edges that close writes: a mark left behind by a run that failed after reopening must not make a fix read as superseded. These removals are the run's first writes, before any opening or close, so a close never commits while an earlier close's mark is still on the exposure.

The run counts `superseded` (closes that carried the edge) and `superseded_marks_removed`.

**An exposure closed before the edge existed** has none. The collector's actor holds `grid.read` and not `grid.read_history`, so the collector cannot judge an old close and writes nothing for it. The reader judges it instead, the same way every time, from history (`supersession.judge_from_history`): at the time of the exposure's latest closing, one of its findings read `open`, and another exposure with a live `EXPOSES_COMPLIANCE_FINDING` edge to that finding read `open`. No migration and no stored value is needed, and the exposures already closed in the field are corrected on upgrade. This is a narrower fill-in than Q263b asked for: the judgement is made, the edge is not written for those. History does not hold two things, so the judgement cannot see them: an `EXPOSES_COMPLIANCE_FINDING` edge since removed (the finding later moved on to a third exposure), and whether the finding still concerned a vulnerability at that time.

**One judging module** (`tap_plugin/fedramp_20x_vdr/supersession.py`). `read_supersession` reads the edges; `Supersession.of` gives an exposure's successors and `Supersession.predecessors` everything it replaced, through a chain of any length; `judge_from_history` is the judgement above; `superseded_exposures` is the one call for a reader of current state, such as the `regscale` emitter (Issue# 40 - regscale-tap), and returns every closed, superseded exposure with its successors. `finding_gone` is the rule for an exposure whose finding is gone, `FINDING_DELETED` and `FINDING_UNLINKED` its two reasons, and `finding_gone_exposures` the call for a reader of current state, beside `superseded_exposures`; `held_before` says which exposures held an exposure's findings before it (both below). The report calls the same functions, so both channels judge alike.

**In the report** (`req-fedramp-20x-vdr-mapping`, row 0 of the disposition table). An exposure that reads `closed` at `generated_at` and has a successor the report holds is `superseded`. It is left out of all three documents, as a withdrawn record is, and the run summary counts it (Q263a). None of FedRAMP's four final dispositions is true of it, and listing it with none would count the finding twice. The edges are cut at `generated_at` like every other read (`-mapping-15`): the collector writes an edge with the close it describes, so an edge made after the instant describes a later close.

**What the successor carries** (Q264). Its `providerTrackingId` is its own, since the id is the hash of the key; its `supplementaryRiskInformation` names every id it replaced, through the chain. `detectedAt` carries by itself, being the findings'. Its rating, LEV and IRV are never taken from what it replaced: until a method evaluates it, it reads as unevaluated. Once its own evaluation is complete, `evaluationCompletedAt` and the anchor of every clock are the earliest completion in its predecessor chain, its own included, so a change of identity cannot move a deadline later. Before that its anchor is detection, which is earlier still. The predecessors' PAIN reduction events are kept with its own, in time order; each exposure's history is reduced by itself, so a first rating lower than a predecessor's last is not an event.

A closed predecessor's completion cannot always be read again. The KEV and EPSS action keeps its exploitability record on a superseded exposure (`req-fedramp-20x-vdr-kev-epss-8`), so the completion of an exposure superseded since then is recomputed as it was. An exposure closed before that, or before the edge existed, had its record withdrawn. Where the completion cannot be recomputed, the time the predecessor's method backed PAIN (`evaluated_at`) stands for it. Where the predecessor's evaluation had been complete, that time is never later than the completion was, so the clock is never moved later by it. A predecessor whose evaluation was never complete (PAIN backed, a flag never analyzed) cannot be told apart from one whose record was withdrawn, so its `evaluated_at` is used too; that can only make the successor's deadline earlier, never later.

**Reports already issued** (Q264e) stay as issued: a kept file is never rewritten (`req-tap-files-immutable`), and no period is re-issued. The historical document is rebuilt in full on every run, so the next one is correct. The run summary says how many of the records it left out as superseded the offering's last kept historical document still called `Remediated`; from the run after, that is none.

**When the finding is gone** (George, Q456; Issue# 130 - fedramp-20x-vdr-tap). The collector also closes an exposure when its finding is deleted, or when the finding stays `open` and loses its `CONCERNS_COMPLIANCE_VULNERABILITY` edge: either way the finding has left the open, vulnerability-linked set. Nothing replaced the exposure, so it is not superseded, and nothing was fixed, so it is not remediated. It is treated exactly as a withdrawn exposure is: left out of all three documents, and listed in the run summary with a reason. The reasons are an open list of two today, held in `supersession.py` beside `superseded_exposures`:

| Reason | When |
| --- | --- |
| `finding_deleted` | The exposure reads `closed`, and it has no `EXPOSES_COMPLIANCE_FINDING` edge to a finding. Deleting a finding ends its edges, so this is an exposure whose findings were all deleted. |
| `finding_unlinked` | The exposure reads `closed`, and one of its findings read `open` at the exposure's latest closing and had no `CONCERNS_COMPLIANCE_VULNERABILITY` edge at that closing. The collector closes an exposure only when every finding of it has left the open linked set, so that finding left by losing its vulnerability. |

Nothing is stored: no field, no edge and no migration. The reading is derived each time it is made (`supersession.finding_gone`). The report makes it as of `generated_at`: the exposures' edges and the findings are listed as they stood at that instant (`req-fedramp-20x-vdr-mapping-15`), so a report of an instant before the deletion still shows the exposure open, with its finding, and one of an instant after leaves it out. `finding_gone_exposures` makes it for now.

**`finding_unlinked` is judged at the closing, not at the report.** Both of its facts, the finding's status and whether it concerned a vulnerability, are read as of the exposure's latest closing. So the answer never changes once the exposure has closed: an exposure that closed while its finding was open and linked reads as it did, even when the link is removed later, and a remediated exposure never turns into a gone one. An exposure that closed as `finding_unlinked` stays so even if its finding is later fixed or linked again, for the same reason a `Remediated` one never flips: the reading is fixed at the close. The link at the closing is read from the edges as they stood then (`report.grid.unlinked_at_close`). A link the finding still has at `generated_at`, made by the time of the closing, already shows it was linked and costs nothing more. For the rest there is one as-of listing for each distinct closing instant, with every finding asked about at that instant in the one call.

*A mixed exposure* (a source exposure with several findings) follows the rule a withdrawn one does, which is that the finding that left `open` last decides (`req-fedramp-20x-vdr-exposure`, "What a source exposure is in the report and the clocks"):

- A finding still `open` when the exposure closed is the last to leave. So one such finding that had lost its vulnerability by then makes the exposure `finding_unlinked`, whatever its other findings did.
- A deleted finding is no longer one of the exposure's findings, so it decides nothing. The findings that remain decide as before: the exposure is `remediated`, or `withdrawn` when the last of them to leave went straight to `withdrawn`. Only when none remains is the exposure `finding_deleted`.

What follows from reading only what the grid holds. The rule is asked only of an exposure that reads `closed`: between the deletion or the unlinking and the collector's next run the exposure is still `open`, and it reads as it did before this rule (with no finding, in no document; with an unlinked open finding, open). A closed exposure whose history holds no version in which it became `closed` fails the read (`IncompleteHistory`, naming it); with a complete history there is always one, the first version when the exposure was made closed. `finding_deleted`, unlike `finding_unlinked`, is read at the instant asked about and not at the closing, because a deleted finding leaves no record to build. An exposure that closed for another reason and whose findings were all deleted later also reads `finding_deleted`, from the deletion on: with no finding there is no record to build, and before this rule it was in no document either. A `superseded` exposure stays `superseded` (row 0 of the disposition table comes first). An exposure whose finding is gone is never judged superseded from history: history does not hold whether a finding concerned a vulnerability, and the first of two exposures of one unlinked finding to close would read as replaced by the second. A `SUPERSEDED_BY_EXPOSURE` edge the collector wrote for it stands.

**When a finding moves without a close** (George, Q457, "carry the clock"; Issue# 131 - fedramp-20x-vdr-tap). A finding can pass from one open exposure to another with neither closing: a source exposure loses one binary, and that binary's finding gets an exposure of its own (`edges_moved`, `req-fedramp-20x-vdr-exposure-collector-7`). Nothing is superseded, so the rule above gives the new exposure nothing. Its clock is carried all the same. An exposure's clock anchor is the earliest completed evaluation among:

1. its own;
2. the exposures it replaced, through the chain (above);
3. any exposure that held one of its current findings before it did and was `open` when it received the finding, and any that so held a finding of an exposure it replaced.

**Only the time is taken.** A rating, LEV, IRV, PAIN reduction event or any other evaluation result is never inherited from an exposure in 3, and that exposure is not named in `supplementaryRiskInformation`: it was not replaced. As for a successor, the exposure reads as unevaluated until a method evaluates it, and its anchor is detection until then. **An exposure can therefore be overdue at the moment it is evaluated:** its deadline runs from an evaluation completed earlier, under another exposure. That is intended: the vulnerability has been known and evaluated since then, and a change of bookkeeping must not buy it time.

"Held before" is read from the history of the `EXPOSES_COMPLIANCE_FINDING` edges (`supersession.held_before`, fed by `report/grid.py`). An exposure held a finding before another when its edge to that finding was made earlier, whether it still has the edge or not. Edges that one batch made were made together: two exposures opened for one finding in one collector run (two containers of one image, say) did not hold it one before the other, and neither takes the other's time. An exposure that still has the edge at the instant, open or closed, is in the report's own listing. One that lost it (the move removes the old edge) is found in two steps: the source exposures that could have held the finding are found by key (the finding's `source`, the `vuln_id` of a vulnerability the finding concerns, and the receiving exposure's own owner and container), since only a source exposure can lose one finding and stay open; then the edges between those and the finding are listed as they stood when the receiving edge was made. The collector removes moved edges after every other write of its run, so the old edge is still there at that moment. As everywhere in the report, this is judged as of `generated_at`: the current findings are the ones the exposure had then, and a report of an instant before the move shows the old exposure holding the finding and the new one not at all.

**Which earlier holder counts** is decided in one place, `supersession.holder_carries_clock`. Today: only a holder that read `open` at the moment the receiving exposure's edge was made. An exposure remediated, or closed any other way, before that moment gives nothing, so a finding that reappears under a new exposure a year after the old one was fixed does not inherit the year-old anchor. The alternative is that any earlier holder counts, open or not; that is a one-line change in that function. The rule awaits the maintainer's final word (Q467). The carry from a superseded predecessor (item 2) does not pass through it and is unchanged: the collector opens a successor before it closes what the successor replaces, so a predecessor was open then in any case.

A holder that was open then and is closed at `generated_at` gives its completion the way a closed predecessor does (above): its `evaluated_at` stands for a completion that cannot be read again. A holder that is open at `generated_at` gives only a completion that can be read in full, since an open exposure whose evaluation is not complete reads as unevaluated itself.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-supersession-1 | Marked With The Close, For Each Key Part | Implemented | A close made while one of the exposure's findings is still open under another open exposure carries a `SUPERSEDED_BY_EXPOSURE` edge to each such exposure, in the run that closes it. Tested for a change of component (an operating system node arrives; a vendor statement arrives), a change of owner (a program is found to run the package) and a stopped container while another runs the image. The findings stay open, and a second run writes nothing. | Q263b, Q263c. |
| req-fedramp-20x-vdr-supersession-2 | A Fix Is Still A Fix | Implemented | An exposure closed because its finding resolved gets no edge and is `remediated`, including two exposures of one finding closed together. After a re-key, the fix is reported once, under the successor, and the superseded exposure stays out. | |
| req-fedramp-20x-vdr-supersession-3 | Closed Before The Edge Existed | Implemented | An exposure closed with no edge, whose history shows its finding open under another open exposure at its closing, is judged superseded by `judge_from_history`, `superseded_exposures` and the report alike; the next report holds no `Remediated` record for it. The collector writes nothing for it and stays idempotent. | Q263b, narrowed: the collector may not read history. |
| req-fedramp-20x-vdr-supersession-4 | Reopening Clears The Mark | Implemented | When a superseded exposure reopens, its edges are removed in that run, and the exposure that closes in its place is marked. Its next close, by a fix, is `remediated`. An open exposure that still holds a mark and closes by a fix loses the mark in that run and is `remediated`. An edge made after `generated_at` does not change that instant's report. | Review of PR# 129 - fedramp-20x-vdr-tap. |
| req-fedramp-20x-vdr-supersession-5 | Successors Cite What They Replaced | Implemented | The successor's `supplementaryRiskInformation` names the `providerTrackingId` of every exposure it replaced, through a chain of any length; a loop in the edges ends the walk. The screen cuts none of the ids. Only an exposure on the successor's runner is named (`-supersession-11`). | Q264a. Q469. |
| req-fedramp-20x-vdr-supersession-6 | The Clock Does Not Restart | Implemented | A successor not yet evaluated has no `evaluationCompletedAt`, rating, LEV or IRV. Once its own evaluation is complete, its `evaluationCompletedAt`, its deadline and its acceptance clock run from the earliest completion in its predecessor chain, followed only through exposures on its own runner (`-supersession-11`). An exposure with no runner takes no completion and gives none. A container that stopped while another runs the image gives the running one nothing: its superseded exposure is left out and cited by no row, which is the expected behaviour, since a stopped container is not vulnerable (George, Q471). A predecessor whose exploitability record was withdrawn still gives its `evaluated_at`. | Q264b, Q264c. Q469. |
| req-fedramp-20x-vdr-supersession-7 | Reductions Are Kept | Implemented | The predecessors' PAIN reduction events appear in the successor's `painReductionEvents` with its own, in time order. A successor first rated lower than its predecessor's last rating adds no event for that. Only a predecessor on the successor's runner gives its events (`-supersession-11`). | Q264d. Q469. |
| req-fedramp-20x-vdr-supersession-8 | Issued Reports Stay; The Run Says So | Implemented | A run that leaves out a superseded record its offering's last kept historical document called `Remediated` says how many in its summary; the next run does not. The earlier file is unchanged. | Q264e. |
| req-fedramp-20x-vdr-supersession-9 | A Finding That Is Gone Is Not A Fix | Implemented | An exposure the collector closed because every finding of it was deleted reads `finding_deleted`; one closed because its finding stayed `open` and lost its vulnerability reads `finding_unlinked`; `finding_gone_exposures` returns both, and `superseded_exposures` neither. An exposure closed because its finding resolved stays `remediated`. Of a source exposure's two findings: one resolved and one deleted is `remediated`; one resolved and one unlinked is `finding_unlinked`; both deleted is `finding_deleted`. An exposure that closed while its finding was open and linked, with no other exposure of the finding, reads `remediated`, and still does after the finding's link is removed, in `finding_gone_exposures` too; one that closed `finding_unlinked` still is after its finding is resolved. A report as of an instant before the deletion or the unlinking shows the exposure open with its finding. Nothing is stored. | Q456 (George, 2026-12-30). Issue# 130 - fedramp-20x-vdr-tap. |
| req-fedramp-20x-vdr-supersession-10 | The Clock Follows The Finding | Implemented | When a finding moves from one open exposure to another on the same runner (`-supersession-11`) with no close, the receiving exposure, once its own evaluation is complete, has the `evaluationCompletedAt` of the exposure the finding left, when that is earlier; its rating, LEV and IRV are its own, it has no reduction event of the other's, and it names no replaced id. Until it is evaluated it has no `evaluationCompletedAt`. An exposure whose findings no other exposure held keeps its own time, and so do two exposures one batch opened for one finding. An exposure that closed before another received its finding gives that one nothing, and one that was open then gives its time; `holder_carries_clock` is the one function that says so. A finding that moved and whose new exposure was then superseded gives the last exposure the earliest time of all three. A report as of an instant before the move shows the first exposure with its own time and the receiving one not at all. | Q457 (George, 2026-12-30). Issue# 131 - fedramp-20x-vdr-tap. |
| req-fedramp-20x-vdr-supersession-11 | Nothing Crosses A Runner | Implemented | An exposure takes a completion time, a reduction event or a cited id only from an exposure on its own runner: the same container when it has one, otherwise its one host, where a host owner and a program owner on one host are one runner (`runner_of`; `same_runner` is the one function that compares two). An exposure with more than one container, or with no container and not exactly one host, has no runner: it takes nothing and gives nothing, and two such exposures are not one runner. A second container that starts an image in a later run keeps its own `evaluationCompletedAt`. A container that stops while another runs the image is still superseded and never `remediated` (`-supersession-1`); the running container's exposure keeps its own `evaluationCompletedAt`, shows none of the stopped one's reduction events and does not name it, so the stopped exposure is left out of the report and cited by none. That is the expected behaviour: a stopped container is not vulnerable (George, Q471). The `SUPERSEDED_BY_EXPOSURE` edge, `superseded_exposures` and the collector are unchanged. | Q467, Q469, Q471 (George, 2026-12-31). Issue# 131 - fedramp-20x-vdr-tap. |

### Host Group Consolidation
----
RID: `req-fedramp-20x-vdr-grouping`

Status: `Implemented`

A fleet of machines built alike carries the same vulnerability once per machine, so its report lists one vulnerability as many records. FedRAMP allows a provider to consolidate these. This requirement adds an optional pass to report generation: when a report configuration names `computing_core__host_group`s, the records of each named group's hosts that are duplicates of one another are written as one record. It is a pass over the records the report has already built. Everything before it stays as built: findings, their edges to hosts and packages, exposures, supersession, evaluations, analysis records, the deadline Searches, the pages and the emitter. Built for Issue# 140 - fedramp-20x-vdr-tap.

Ruled by George, 2026-12-19, on PR# 141 - fedramp-20x-vdr-tap: "what we're looking for is the shortest path to overlay the host calculation on top of what is already in place. this is not a refactor of the existing processes that have been built, but as a consolidation pass that could be applied following the current set of evaluations. it could be implemented as a form of post-processing step in the report generation process, where a report could be generated with different groupings of vulnerabilities. the implementation should leave all the existing machinery in place for findings, edges to hosts, packages, etc." A first draft of this section proposed one exposure per group, with a declaration node, a new owner kind and supersession on declaring; that design is withdrawn and none of it remains.

**The rule it rests on.** VER-EVA-GRV, Group Vulnerabilities, a SHOULD for Classes B, C and D, read from `https://www.fedramp.gov/2026/reference/vulnerability-evaluation-and-reporting/` on 2026-12-19 (FedRAMP Consolidated Rules for 2026, the site's "Latest Rules (CR26.v33)"; the rule's changelog has one entry, 2026-06-24):

> Providers SHOULD evaluate detected vulnerabilities, considering the context of the cloud service offering, to identify logical groupings of affected information resources that may improve the efficiency and effectiveness of vulnerability response by consolidating further activity; FedRAMP Vulnerability Detection and Response rules are then applied to these consolidated groupings of vulnerabilities instead of each individual detected instance.

**How much of the rule this adopts.** The rule says the detection and response rules are applied to the groupings instead of each detected instance. This requirement applies the groupings to what is reported, and to nothing else: each exposure is still evaluated by itself, and the deadline Searches, the exposure pages and the emitter still count each exposure. It is a partial adoption of a SHOULD, chosen by the owner (the ruling above) as the shortest overlay on what is built. A consolidated record's deadline and overdue status are the worst of its members', so reporting by group never shows a later deadline than reporting by host would. Two nearby texts are not the basis. VDR-CSO-SIR (Sampling, a MAY) lets a provider "sample effectively identical information resources, especially machine-based information resources, when performing vulnerability detection": it is about which machines are scanned, and this requirement drops no scan and no finding. RFC-0012's FRR-CVM-09 ("Providers SHOULD group similar vulnerabilities detected across different resources together for tracking, action, and reporting") was the draft form; the RFC says of itself that it is a draft that applies to no authorization.

#### Prior art

- **`computing_core__host_group`** (`req-computing-core-host-group`). A named set of hosts keyed by an open group type and a `stable_id`; hosts join by `MEMBER_OF_HOST_GROUP`, a reference; a host may be in several groups. computing_core names no group type, so any plugin can write groups of its own type, such as a provider's scaling groups or a fleet derived from what the machines have in common. This requirement adds no group type and no declaration node of its own: it reads the groups the grid already has.
- **The report action's configuration** (`req-fedramp-20x-vdr-report-action`). A report is already one run of one configuration for one offering and scheme. The groups in scope are one more setting of that configuration, so two configurations can report the same grid under different groupings.
- **The source exposure** (`req-fedramp-20x-vdr-exposure-7`, Q197) already keeps one exposure for the binaries of one source package on one runner. It is unchanged, and this pass runs after it: a source exposure's record is consolidated across hosts like any other.

#### Implementation

**The setting.** The `vdr_report` action's configuration gains one field, `consolidate_host_groups`: a list, required, of host group keys, each `{"host_group_type": ..., "stable_id": ...}`, without repeats. An empty list means no consolidation and is the only value that changes nothing. `CONFIG_SCHEMA_VERSION` becomes `2`, with a migration step from version 1 that adds the field as `[]`, so a stored configuration keeps producing what it produced. A named group the grid does not hold fails the run and the self-test, naming it; nothing is kept. The run's summary names the groups applied.

**Who may declare a group** (George, Q286: "any grid writer may declare, what makes it applicable is that the groups in scope are passed to the configuration of the report generation plugin"). A host group is written like any other node. It affects a report only when an operator holding `cares.configure` names it in that report's configuration, and the run pins the configuration revision it read.

**Where the pass runs.** Step 3 of a run (`req-fedramp-20x-vdr-report-action`) builds one record per exposure and gives each its disposition and its document (`req-fedramp-20x-vdr-mapping`). The pass runs at the end of step 3, on those records, before validation. It reads one more thing from the grid, at `generated_at` like every other read: the `MEMBER_OF_HOST_GROUP` edges of the named groups. It writes nothing to the grid.

**Which records are consolidated.** A record is a candidate when its exposure has no container, and its host (the owner, for a host-owned exposure; the host the owning program runs on, for a program-owned one) is a member of exactly one named group. Candidates are consolidated into one record when they share all of:

- the document array they are in (the detail report's records; Accepted Vulnerability Info's; the historical document's `activeVulnerabilities` or `acceptedVulnerabilities`);
- their disposition (`active`, `partially-mitigated`, `fully-mitigated`, `accepted`, `remediated`, `false-positive`), so each status the report already has is grouped by itself (George, on Q282: "there would be one grouping applied to open findings, one to remediated, mitigated, etc. the same host grouping logic would apply to each category");
- the host group;
- the finding source, the set of vulnerabilities (`vuln_id`s) the exposure's findings concern, and the exposure's `component_ref` (Q282c). A program-owned exposure and a host-owned one are consolidated together (Q282d);
- for an `accepted` record, the thing that made it accepted: the same exception, or the 192-day rule;
- what is known of them: whether the member is rated, whether a reachability record covers it, and whether an exploitability record covers it. A rated member is never consolidated with an unrated one, nor an analyzed member with an unanalyzed one, so consolidating never hides a rating or an analysis that the unconsolidated report shows (found in review of PR# 141 - fedramp-20x-vdr-tap).

A vulnerability fixed inside the period on three of a group's five hosts is therefore two records: one `Remediated`, one still active. Where a first draft asked that a group read as remediated only when every member is fixed (Q283b), grouping by disposition replaces that: the fixed members and the open members are never one record. An exception likewise needs no rule of its own (Q283d): the members it covers take its disposition and are grouped with each other, and the members it does not cover are grouped apart, so an exception never settles a member it does not cover.

What is never consolidated, and appears exactly as it does without this requirement: a record whose exposure has a container (Q284a); one whose host is in no named group; one whose host is in two or more named groups (Q284b: "it should show up on the report as it does today, its findings count ungrouped"); one with no host (`owner_kind` `none`); a `superseded` or `withdrawn` exposure, or one whose finding is gone, which is no record already; and a closed exposure whose host no longer has a membership at `generated_at`. A set of one candidate is left as its own record with its own id.

**The consolidated record.** It is built from its members' records, and from nothing else:

| Field | Value |
| --- | --- |
| `providerTrackingId` | `vdr-group:` followed by the SHA-256 hex digest of the canonical JSON of every discriminator of the grouping: the document array is implied by the document, and the rest are the group's reference, the finding source, the sorted `vuln_id`s, the `component_ref`, the disposition (the status), what made an `accepted` record accepted (the exception's natural key, or the 192-day rule), whether the members are rated, whether a reachability record covers them, and whether an exploitability record covers them. So no two records of one document share an id. A group's id therefore changes when its members become rated or analyzed, as it does when their status changes (George, Q287a and Q290). It names no host. |
| `detection.detectedAt` | The earliest among the members (Q283a). |
| `detection.detectionSource` | The members' value when they agree, else the finding source. |
| `vulnerabilityDescription` | The members' (they concern the same vulnerabilities). |
| `evaluationCompletedAt` | Set only when every member has one; then the earliest (George, Q287c): the anchor the earliest member deadline runs from, as a replaced exposure takes the earliest completion in its chain on its own runner (`-supersession-6`, `-supersession-11`). Omitted otherwise. |
| `isInternetReachable`, `isLikelyExploitable` | When the members have the field (they all do or none does, by the grouping), `true` when any member's is `true` and `false` when every member's is `false` (Q283c). Omitted when the members have none, as for an unanalyzed record today. |
| `currentRating`, `potentialAgencyImpact` | The highest among the members (Q283c). Omitted when the members are unrated (all are or none is, by the grouping), as for an unrated record today. |
| `painReductionEvents` | The group's rating over time is the highest of its members' ratings at each instant, from the members' histories already read; an event is each time that highest fell. Omitted when the members are unrated. |
| `overdueStatus` | Overdue when any member is, with that member's explanation; the earliest deadline among the members decides. |
| `supplementaryRiskInformation` | The allowlist content of the members, each item once, and each absence that applies to any member. Nothing about the group, its hosts or their number is added (Q284c: "we should not add any content to the report that is not required. host grouping counts are available on the grid as needed"). |
| `finalDisposition` | The members' (they share a disposition). |
| `acceptanceRationale` | The members' (they share what made them accepted). |

For a `remediated` or `false-positive` record, the time its disposition changed is the latest among the members that changed inside the period.

**What the run reports.** The run summary, not the documents, gives for each named group the number of records consolidated and the number of records written for them, and the number of records left alone because their host is in several named groups. The members of a consolidated record are found on the grid: the group, its member hosts and their exposures. Membership is read as it stands at `generated_at`, so a host added to a named group after a configuration was written is consolidated from the next run, and that run's summary shows the group's counts (Q286: any grid writer may declare a group; the configuration is what makes it apply).

**Built once.** The pass is in this plugin's report path, after every scheme's evaluations are read, so every VDR method's report gets it and no method plugin changes.

#### As built

`report/consolidate.py` holds the pass: `discriminators` (what a record is grouped by, or that it is no candidate), `group_tracking_id`, `plan_consolidation` (the sets of two or more), `consolidated_detail` (the record) and `write_consolidated`. `report/records.py` calls it from `build_documents` only when the configuration names a group; with none the module is not imported. `report/grid.py` adds the two reads: `named_host_groups` (each named group by natural key; one the grid lacks raises, naming every missing key) and `host_groups_of` (each exposure's host through `analysis.exposure_targets`, the reading the analysis records already use, and that host's `MEMBER_OF_HOST_GROUP` edges to the named groups, cut at `generated_at`). The action checks the named groups before it reads the exposures.

Where the text above leaves a choice, the build makes these, each the reading that hides least:

- **One id for a group across the three documents.** Which records are consolidated is decided once, over every record a document can hold, so a group has one `providerTrackingId` in all three. The historical document shows the record built from all of the set's members. A period document shows it built from the members that belong in that period: every member of a record still live, and for a `Remediated` or `False Positive` record the members whose disposition changed inside the period. With none inside the period, the period document has no record for the set. Grouping a period's members by themselves would instead put two records with one id in the historical document, since the id does not carry the period.
- **A record whose findings concern no vulnerability is never consolidated.** The set of `vuln_id`s is what says two records are the same vulnerability; two records with none share nothing that says so.
- **A program-owned exposure whose program runs on more than one host is never consolidated**, since it has no single host. Neither is a record accepted by an exception whose natural key was not read.
- **Reductions of replaced exposures are kept.** A member that replaced another exposure carries that exposure's reduction events (`-supersession`, Q264d); the consolidated record keeps them, each once, beside the events computed from the members' own ratings.
- **`supplementaryRiskInformation`** lists the members' items in the order a single record lists them, each once.
- **The self-test's one-record cap** (`req-fedramp-20x-vdr-report-action-7`) is applied after the pass, so a self-test of a configuration that names a group checks the group exists and builds a consolidated record when there is one.
- **A named group missing from the grid** fails the run after the chain claim and before any exposure is read; the claim, which holds no period, is all that is written (as for an invalid document, `req-fedramp-20x-vdr-report-action-4`).

**Measured** (no limit, cap or timeout was changed): on 2026-12-19, one synthetic grid of 20,000 open exposures (200 hosts in four host groups of 50, 100 vulnerabilities, every exposure rated and analyzed), full runs through the action on a shared development machine. With no group named: 523.7 s, 20,000 records in the detail report. With all four groups named: 510.8 s, 400 records (each group 5,000 records into 100). The pass and its two reads add nothing measurable to a run; both runs are inside the 30-minute `DEADLINE` (`req-fedramp-20x-vdr-report-action-9`), about as the 505.1 s measured for it.

#### What changes when no group is named, and what breaks

In the documents, nothing: with `consolidate_host_groups` empty, the three documents are byte for byte what they were. In the configuration, this is a **breaking change**, confirmed by George (Q288): `consolidate_host_groups` is a required setting, stored configurations are migrated, and the release that ships it is a minor version bump of this plugin, with the change marked breaking in its commit. Three things to know before it is built:

- The configuration schema changes (version 2). Stored configurations are carried by the migration step; a boot profile or bundle that writes a `vdr_report` configuration must name the field once the release that adds it is installed.
- A consolidated record's `providerTrackingId` is the group's, not an exposure's, so `req-fedramp-20x-vdr-mapping-2` (the same id as the `regscale` emitter) holds only for records that are not consolidated. The emitter and the pages stay per exposure.
- Periods chain per offering, scheme and kind across configurations (`req-fedramp-20x-vdr-period`). Naming a group, or changing the groups named, between two periods changes which ids the later period carries; reports already kept stay as issued.

#### Settled on the pull request

George, 2026-12-19: "287 yes to all. 288 confirm 289 yes".

1. **The id when a group is partly fixed** (Q287a). The disposition is part of the consolidated id, so the `Remediated` record and the active record of one group never share an id in one document. The id of the active record is therefore not the id its members' remediation is later reported under.
2. **A named group that is not on the grid** (Q287b). The run fails, naming it.
3. **`evaluationCompletedAt` of a consolidated record** (Q287c). The earliest member completion.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-grouping-1 | Empty Means Unchanged | Implemented | With `consolidate_host_groups` `[]`, each of the three documents is byte for byte what the same run produced before this requirement. A version 1 configuration is migrated to `[]` and its next run is unchanged. A configuration without the field is refused. | `tests/test_host_group_consolidation.py`: `::TestThePass::test_no_group_named_gives_the_documents_byte_for_byte`, `::test_a_version_1_configuration_migrates_to_no_groups`, `::test_a_stored_version_1_configuration_runs_unchanged_and_is_migrated`, `::test_a_configuration_without_the_field_is_refused`. |
| req-fedramp-20x-vdr-grouping-2 | Nothing Upstream Changes | Implemented | A run with a group named writes only what a run writes today (the three report nodes, their files, the chain). After it the exposures, their edges, the evaluations and the analysis records are what they were, and the deadline Searches, the exposure pages and `open_exposure_rows` return what they returned. | George, 2026-12-19: leave the existing machinery in place. `tests/test_host_group_consolidation.py``::test_a_run_with_a_group_named_changes_nothing_upstream`. |
| req-fedramp-20x-vdr-grouping-3 | One Record Per Group And Status | Implemented | CVE-2099-0010 active on package `widget` on three hosts of one named group is one record in the detail report where it was three. A fourth host outside the group keeps its own record and id. | Q282 a to d. `tests/test_host_group_consolidation.py``::TestThePass::test_three_hosts_of_one_group_are_one_record_and_a_host_outside_keeps_its_own`, `::test_a_run_writes_one_record_for_three_hosts_of_a_named_group`. |
| req-fedramp-20x-vdr-grouping-4 | Each Status Grouped By Itself | Implemented | With the finding resolved inside the period on two of the three hosts, the detail report holds one `Remediated` record and one active record for the group, with different ids (Q287a). With an `accepted-risk` exception in force on one of three active members, that member is one record in Accepted Vulnerability Info and the other two are one record in the detail report. Two members accepted by two different exceptions are two records with different ids; no document holds two records with one `providerTrackingId`. | George on Q282; replaces Q283b and Q283d. `tests/test_host_group_consolidation.py``::TestThePass::test_fixed_members_and_open_members_are_two_records`, `::test_an_exception_settles_only_the_members_it_covers`, `::test_members_accepted_by_different_exceptions_never_share_a_record_or_an_id`, `::test_a_period_document_shows_the_members_that_closed_inside_it_under_the_same_id`, `::test_a_run_groups_the_fixed_members_apart_from_the_open_one`. |
| req-fedramp-20x-vdr-grouping-5 | Program And Host Owners Merge | Implemented | A member the host owns and a member a program on another host of the group owns, same vulnerability and component, are one record. | Q282d. `tests/test_host_group_consolidation.py``::TestThePass::test_a_program_owner_and_a_host_owner_are_one_record`, `::test_a_program_on_one_host_and_a_host_owner_on_another_are_one_record`. |
| req-fedramp-20x-vdr-grouping-6 | Left Alone | Implemented | A record whose exposure has a container, whose host is in no named group, whose host is in two named groups, or whose owner is `none` is in the document exactly as without this requirement; the run summary counts the hosts in several named groups. | Q284a, Q284b. `tests/test_host_group_consolidation.py``::TestThePass::test_a_record_that_is_no_candidate_is_exactly_what_it_was`, `::test_a_different_component_source_or_vulnerability_is_another_record`, `::test_a_container_two_groups_no_group_and_no_owner_are_left_alone`. |
| req-fedramp-20x-vdr-grouping-7 | Worst Member, Earliest Clock, Nothing Hidden | Implemented | Members detected on days 1 and 8, rated N3 and N4, one internet-reachable: the record has `detectedAt` day 1, rating N4 and `isInternetReachable` true; with completions on days 2 and 9 its `evaluationCompletedAt` is day 2. With one member overdue the record is overdue. A member rated N5 and an unrated member are two records: one shows N5, the other shows no rating. A member with a reachability record and one without are two records. In each case the two records have different ids. | Q283a, Q283c, Q287c. The last two found in review of PR# 141 - fedramp-20x-vdr-tap. `tests/test_host_group_consolidation.py``::TestThePass::test_worst_member_and_earliest_clock`, `::test_one_overdue_member_makes_the_record_overdue_with_its_explanation`, `::test_a_rating_or_an_analysis_is_never_hidden_by_a_member_without_one`, `::test_reduction_events_are_each_time_the_highest_member_rating_fell`. |
| req-fedramp-20x-vdr-grouping-8 | Nothing Added To The Documents | Implemented | A consolidated record has no field and no supplementary text that an unconsolidated record lacks: no group name, no host name, no member count. Its `providerTrackingId` is the same on the next run with the same members' dispositions, and when a member host is replaced by another. All three documents validate against the pinned schemas. | Q284c. `tests/test_host_group_consolidation.py``::TestThePass::test_nothing_is_added_and_the_id_names_no_host`, `::test_each_item_of_supplementary_text_appears_once_and_an_absence_of_any_member_is_said`. |
| req-fedramp-20x-vdr-grouping-9 | Named By The Configuration | Implemented | A host group no configuration names changes no report. Two configurations naming different groups give differently consolidated documents from one grid. A named group the grid does not hold fails the run and the self-test, naming it, and nothing is kept. | Q286, Q287b. `tests/test_host_group_consolidation.py``::test_only_a_named_group_consolidates_and_two_configurations_differ`, `::test_a_named_group_the_grid_does_not_hold_fails_the_run_and_the_self_test`, `::test_a_membership_made_after_the_report_instant_is_not_in_that_report`. |
| req-fedramp-20x-vdr-grouping-10 | The Run Says What It Consolidated | Implemented | The run summary gives, for each named group, the records consolidated and the records written for them. | `tests/test_host_group_consolidation.py``::TestThePass::test_the_summary_counts_each_named_group`, `::test_a_run_writes_one_record_for_three_hosts_of_a_named_group`. |

### Evaluation
----
RID: `req-fedramp-20x-vdr-evaluation`

Status: `In Development`

A `vdr_evaluation` is one method's end result for one exposure: how badly an agency could be hurt there (VER-EVA-EPA, the PAIN). FedRAMP's evaluation rules also ask whether the vulnerability is likely to be exploited (VER-EVA-ELX) and whether the internet can reach it (VER-EVA-EIR); those are analysis records, not a method's verdict (`req-fedramp-20x-vdr-reachability`, `-exploitability`; George, Q201a, Q202c), so the evaluation carries PAIN only. The evaluation is a node, not fields on the exposure, because it is a judgement made by a method at a time, with a rationale and backing, and several methods judge one exposure.

#### Implementation

Entity type `fedramp_20x_vdr__vdr_evaluation`. Default dimensions `{"fedramp.rule": "vdr"}`.

| field | meaning |
| --- | --- |
| `finding_source`, `finding_source_key`, `component_ref`, `owner_kind`, `owner_ref`, `container_ref` | The key of the exposure evaluated, copied verbatim. Required. With `scheme` they are the identity. |
| `scheme` | Free text, 1 to 64 characters, required. Names the method that made this evaluation: `stackarmor` for `stackarmor_vdr`, `coalfire` for `coalfire_vdr`. Part of the identity, so one exposure carries one evaluation per method. The dimension `vdr.scheme` is stamped from it. |
| `pain` | One of `N0` to `N5`, or `null`. The Potential Agency Impact N-rating of VER-EVA-EPA. |
| `evaluator` | Who made the evaluation, as a string, or `null`. A method writes its own name. |
| `evaluated_at` | `format: date-time`, or `null`. When the evaluation was made. |
| `rationale` | Free text, or `null`. |

`NATURAL_KEY = ("finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref", "scheme")`. The identity is the exposure's, plus the scheme, so an evaluation is found again on any grid the exposure is. A dimension cannot be part of an identity (`req-grid-entity-natural-key-10`), which is why the scheme is a column and the dimension a copy. Display name is the exposure's prefixed `VDR `.

`EVALUATES_EXPOSURE` runs from a `vdr_evaluation` to a `vdr_exposure`, declares the plain identity `{"discriminators": []}` and carries the default dimension. The finding is reached through the exposure (`EXPOSES_COMPLIANCE_FINDING`). `EVALUATES_COMPLIANCE_FINDING` is removed: pre-users, the grid is reloaded rather than migrated (ruled 2026-11-13). The schema migration that re-keys the evaluation (`0002_exposures`) therefore refuses to run, changing nothing, on a database that holds any `vdr_evaluation` row, with an error telling the operator to reload the grid; on an empty table it does nothing. Removing old-shape evaluations by deletion in the migration follows once the bootloader actor holds `grid.delete` (George, Q152, 2026-11-29).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-evaluation-1 | Keyed By The Exposure And Scheme | Implemented | `vdr_evaluation` declares the key above; two writes for one exposure and one scheme are one node; one exposure under two schemes is two nodes; one finding in two containers is two evaluations per scheme. | Was keyed by the finding and scheme (2026-10-21); re-keyed to the exposure 2026-11-29 (George). |
| req-fedramp-20x-vdr-evaluation-2 | Null Is Unobserved | Implemented | A factor, `evaluator`, `evaluated_at` or `rationale` that no writer set is stored as `null`, never as `false`, `N5` or an empty string. | |
| req-fedramp-20x-vdr-evaluation-3 | Values Are Checked | Implemented | `pain` outside `N0` to `N5`, a non-boolean factor, or an `evaluated_at` that is not a date-time is refused. | |
| req-fedramp-20x-vdr-evaluation-6 | Pain Is Accepted | Implemented | A write that sets `pain` is accepted. A `pain` counts only when a method backs it (`req-fedramp-20x-vdr-method-3`); otherwise it reads as null, like any unbacked factor. | Was "Pain Stays Null In v0". Lifted for method results, ruled by George 2026-11-29; a person or a mitigation lowering PAIN is `req-fedramp-20x-vdr-pain-mitigation` (Backlog, Q200). |
| req-fedramp-20x-vdr-evaluation-4 | Key Matches The Exposure | Proposed | A check reports any evaluation whose exposure key columns differ from those of the exposure it evaluates; `scheme` is not compared. | Detection after the fact. |
| req-fedramp-20x-vdr-evaluation-5 | One Per Exposure Per Scheme | Proposed | A check reports any exposure with more than one `EVALUATES_EXPOSURE` edge from evaluations of the same scheme. | |
| req-fedramp-20x-vdr-evaluation-7 | Scheme Is In The Key | Implemented | `scheme` is a required column of 1 to 64 characters, free text; a write without it, with an empty one or with a longer one is refused. | George ruled 2026-10-21: free text, not a closed list. |
| req-fedramp-20x-vdr-evaluation-8 | Dimension Follows The Column | Proposed | Every evaluation and its edge carry `vdr.scheme` equal to the node's `scheme`; a check reports any that differ. | The column is the identity and the only thing a shipped Search reads (`effective-8`). |
| req-fedramp-20x-vdr-evaluation-9 | Existing Evaluations Become max | Retired | The schema migration adds `scheme` and sets it to `max` on every evaluation that exists. | Retired 2026-11-29 with the TAP 0.6.0 reset (unified-systems-com/tap#1397). |
| req-fedramp-20x-vdr-evaluation-10 | PAIN Only | Implemented | The evaluation has no `likely_exploitable` or `internet_reachable` field: a write naming one is refused, and `method_defaults` and `CITES_INPUT.factors` accept `pain` alone. Migration `0008_evaluation_pain_only` drops the two columns and, like `0002`, refuses to run, changing nothing, on a database that holds any `vdr_evaluation` row, telling the operator to reload the grid. | George, Q200, Q202c ("c yes"). Pre-users: grids are reloaded, not migrated. |

### Evidence For A Factor
----
RID: `req-fedramp-20x-vdr-evidence`

Status: `Retired`

**Retired** (George, Q199, Q201d, with the removal of `vdr_max`, Q198). Evidence no longer hangs off an evaluation: a person states a conclusion as a `network_reachability` or `likely_exploitability` record (`req-fedramp-20x-vdr-reachability`, `-exploitability`), with `CITES_ANALYSIS_EVIDENCE` for audit. `CITES_FACTOR_EVIDENCE`, `data/evidence_basis.json` and its schema are removed. The text below is kept so traceability resolves.

A factor is lowered only by evidence. The evidence is a `compliance_evidence` node from compliance_core, which already means "something that supports a verdict", and an edge from the evaluation says which factor it supports and on what basis. FedRAMP's own rule points the same way: VER-EVA-AIA says to assume exploitation can be automated unless there is evidence proving otherwise.

#### Implementation

`CITES_FACTOR_EVIDENCE` runs from a `vdr_evaluation` to a `compliance_evidence`. The existing `CITES_COMPLIANCE_EVIDENCE` runs from a finding, so it cannot be reused. The name is checked by `validate_plugin` against `req-tap-plugin-edge-naming` when built.

| property | meaning |
| --- | --- |
| `factor` | Required. One of `likely_exploitable`, `internet_reachable`. `pain` is refused in v0, because no basis list for lowering PAIN exists yet; a PAIN set before then has no possible evidence edge and so reads as null (`req-fedramp-20x-vdr-effective-6`). The value joins this list when its bases are specified. |
| `basis` | Required. A value from the closed list in `data/evidence_basis.json`. |
| `note` | Optional free text. |

Identity declares `{"discriminators": ["factor"]}`: one evidence node may support two factors of one evaluation, and those are two edges.

`data/evidence_basis.json` ships with a JSON Schema and a `description` at the top and on every entry. Its first content is the nine justification values of the CycloneDX 1.6 vulnerability analysis (`code_not_present`, `code_not_reachable`, `requires_configuration`, `requires_dependency`, `requires_environment`, `protected_by_compiler`, `protected_at_runtime`, `protected_at_perimeter`, `protected_by_mitigating_control`). They were designed for "not affected" and fit the likely-exploitable and internet-reachable factors; bases for lowering `pain` are not yet specified and are an open item. The `basis` property of the edge definition carries the same keys as an enum, because an edge property schema cannot read a data file, and a test pins the two equal. Extending the list is an edit to those two data files, never to code.

**What the edge proves and what it does not.** The model enforces that evidence exists, names the factor, and carries a basis from a closed list; a check also requires that the evidence is cited by the finding of the evaluated exposure through `CITES_COMPLIANCE_EVIDENCE`, so evidence about nothing in particular cannot be attached to an unrelated finding (`req-fedramp-20x-vdr-evidence-5`). That the evidence supports the chosen value is **human-attested**: the `evaluator` who set the factor vouches for it, and the edge records what they relied on. The plugin does not claim to verify the substance of evidence.

The check (`req-fedramp-20x-vdr-evidence-3`) is a Gryphon query run as a test and as a shipped Search: evaluations where a factor is non-null and no `CITES_FACTOR_EVIDENCE` edge for that factor exists, and evaluations where a factor is non-null but `evaluator` or `evaluated_at` is null.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-evidence-1 | Factor And Basis Required | Retired | An evidence edge without `factor`, or with a `factor` or `basis` outside the lists, is refused. | |
| req-fedramp-20x-vdr-evidence-2 | One Edge Per Factor | Retired | The same evidence node cited for two factors of one evaluation is two edges; cited twice for one factor is one. | |
| req-fedramp-20x-vdr-evidence-3 | Unsupported Factor Reported | Retired | The check returns every evaluation with a non-null factor lacking an evidence edge for that factor, and every one with a non-null factor and a null `evaluator` or `evaluated_at`. | Detection after the fact; write-time enforcement is not possible because the node and its edges arrive in one batch. |
| req-fedramp-20x-vdr-evidence-5 | Evidence Belongs To The Finding | Retired | A check returns every `CITES_FACTOR_EVIDENCE` target that the finding of the evaluated exposure does not also cite through `CITES_COMPLIANCE_EVIDENCE`. | Relevance of the evidence to the value is attested by the evaluator, not verified. |
| req-fedramp-20x-vdr-evidence-6 | Pain Edges Refused In v0 | Retired | A `CITES_FACTOR_EVIDENCE` edge with `factor` of `pain` is refused until a basis list for PAIN is specified. | A person cannot yet lower PAIN with evidence; a method backs its PAIN with `CITES_INPUT` or a declared default instead (`req-fedramp-20x-vdr-method`). |
| req-fedramp-20x-vdr-evidence-4 | Basis List Is Data | Retired | `data/evidence_basis.json` validates against its schema, and a basis is added by editing data: the list and the `basis` enum of the edge definition `CITES_FACTOR_EVIDENCE__fedramp_20x_vdr.edge.json`, which a test pins equal. | The edge definition's enum is the enforced copy because an edge property schema cannot read a data file; no Python changes. Tests: `test_vdr_timeframe.py::TestEvidenceBasisList`. |

### Method Results
----
RID: `req-fedramp-20x-vdr-method`

Status: `Implemented`

A method plugin brings its own house format and writes its end result here, in the one shape every method shares. What makes a method's value count is the method itself, cited: the records it computed from.

#### Implementation

**What a method writes.** For each open exposure it evaluates, one `vdr_evaluation` under its own `scheme` with the `EVALUATES_EXPOSURE` edge, `evaluator` set to the method's name and `evaluated_at` to the time it computed the result. It sets `pain`, and only `pain` (George, Q202c): likely exploitability and internet reachability are analysis records every method reads, not a method's verdict. It writes what its algorithm yields for every open exposure it evaluates, including the value its own documented default gives when an input is missing (an exposure owned by a container or by nobody, a program with no stamp), and leaves a factor null only when it has no answer at all, which reads as the worst case. It is the only writer of its scheme, so it re-sends an evaluation whenever its result changes and replacing the node under its key loses nothing. It never writes another scheme or an exposure. Its house records (weights, calibrations, its own stamps) live in its own plugin; a fact about the system that several methods read (a program's CVSS environmental requirements, its agency scope) is not a house record, and belongs to the substrate that owns that fact, under that substrate's writer rule.

**A method registers its scheme.** At `ready()` a method plugin calls `tap_plugin.fedramp_20x_vdr.methods.register_method(scheme=..., evaluator=..., collector=(scope, key), documented_defaults=(...))`, once per scheme; a second registration of one scheme is refused at startup. `documented_defaults` is required: the names of the defaults the method documents (its seeded policy or calibration records), `()` for a method with none. The `accepts_evidence` argument is removed (Q198, Q201d): no evidence hangs off an evaluation, so there is nothing to accept. The registry is what binds a scheme to the one method that writes it.

**What backs a method's value.** `CITES_INPUT` runs from a `vdr_evaluation` to any node (open target): the method's own records it computed from (for `stackarmor_vdr`, the program stamps and archetypes it read) and the vulnerability facts it used. Property `factors`, required: a non-empty list, without repeats, holding `pain` (the one factor a method sets, Q202c). Identity `{"discriminators": []}`, so an evaluation cites one input once, listing every factor that input backs (George, 2026-11-30, Q162c). A value that rests on one of the method's documented defaults is not cited by an edge: the evaluation names the defaults in its `method_defaults` column, `{factor: [name, ...]}`, using names the method declared at registration. Every evaluation resting on a default would otherwise draw an edge to the same few policy records, which are super-nodes; that is house-internal provenance, so it is a column, not edges and not a dimension (George, Q162a; the same call as the run node's `run_id`). The run configuration that produced the values is likewise two columns, `run_configuration_id` and `run_configuration_version`, not an edge (Q162b). A factor a method sets counts when the evaluation's `scheme` is registered, its `evaluator` equals that registration's `evaluator`, `evaluated_at` is set and is at or after the exposure's `opened_at`, and either a `CITES_INPUT` edge lists that factor, or `method_defaults` names, for that factor, only defaults the method declared. An undeclared name backs nothing, so a typo fails closed. A judgement made before the exposure last opened is about something that went away, so it backs nothing until the method evaluates again. A method-input edge or a named default on an evaluation of an unregistered scheme, or with another `evaluator`, backs nothing, and a check reports it. That the inputs support the value is attested by the method, as an analyzer attests its record (`req-fedramp-20x-vdr-reachability`); the plugin does not re-run the method. The boundary is the same as for analysis records: whoever can submit a GRIFT batch to the grid can write either, and the registry, the check and the node's history are what make a forgery visible. It is not a cryptographic proof of who wrote a node. Accepted for v0 by George, 2026-11-29: grid write access is trusted to assert VDR outcomes, as it is for analysis records; authenticated method writes are `req-fedramp-20x-vdr-method-auth` (Backlog).

**Reading the results.** `backed_factors(exposure_ids, *, scheme, db_alias)` returns, per exposure, `true`, `false` or `None` for `likely_exploitable` and `internet_reachable`, and a level or `None` for `pain`. `scheme` is required and keyword-only, with no default (Q198). The two flags are the analysis resolutions (`resolve_exploitability`, `resolve_reachability`), the same under every scheme. `pain` is the scheme's method backing (`CITES_INPUT` or a declared default in `method_defaults`), and only from an evaluation whose `evaluated_at` is at or after the exposure's `opened_at`: a judgement made before the exposure was last reopened is about an earlier exposure (ruled by George, 2026-11-29, Q146). `factor_sources(exposure_ids, *, scheme, db_alias)` says what decided each. Methods compare exposure by exposure: the evaluations of one exposure, one per scheme.

**The retired edge.** Before v0.4.0 a method cited each input once per factor, and its defaults and configuration by edge, with `CITES_METHOD_INPUT` (identity `{"discriminators": ["factor"]}`). Changing that type's identity in place was not safe. A write of the merged edge between a pair that still held two per-factor edges would find both and be refused as ambiguous, and the grid validates a delete against the type's current identity, so the old rows could no longer be named by their factor. So the merged edge is a new type, and `CITES_METHOD_INPUT` is retired. It stays declared, so rows written before v0.4.0 can be read and deleted by their discriminator, but nothing writes it, it backs nothing, and the check reports every one left. A method deletes its own when it next rewrites the evaluation (George allowed deleting every old-shape edge, Q162c: "we're the only consumer out there right now"). Between the upgrade and that rewrite, an old evaluation reads as the worst case, never better.

**No on-board method.** `vdr_max` (`req-fedramp-20x-vdr-collector`), an all-null method under this contract, is removed (Q198). The worst case it stood for is the read rule: an exposure no method has evaluated is still listed by every Search, the report and emitters, at the worst case (Q200).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-method-1 | One Per Open Exposure | Implemented | A method's run leaves one evaluation of its scheme per open exposure it evaluates, each with `EVALUATES_EXPOSURE`, `evaluator` and `evaluated_at`. | |
| req-fedramp-20x-vdr-method-2 | Input Edge Shape | Implemented | A `CITES_INPUT` edge without `factors`, with an empty list, a repeat, or a factor outside the three, is refused; one input cited for two factors is one edge listing both, found again when re-sent. | Was one edge per factor on `CITES_METHOD_INPUT` until v0.4.0 (Q162c). |
| req-fedramp-20x-vdr-method-3 | A Method Backs What It Sets | Implemented | `backed_factors` returns a method-set value only when the scheme is registered, `evaluator` equals the registered evaluator, `evaluated_at` is set and not before the exposure's `opened_at` (the same bound an exposure-level analysis record has, `-reachability-6`), and a `CITES_INPUT` edge lists that factor or `method_defaults` names only declared defaults for it; otherwise `None`. A `pain` with no such backing reads as N5. | Test: the value without the edge, the edge with `evaluated_at` null, the edge on an unregistered scheme, the edge with another evaluator, and an evaluation made before the exposure reopened all read as unset. |
| req-fedramp-20x-vdr-method-7 | One Method Per Scheme | Implemented | `register_method` refuses a second registration of a registered scheme at startup, and a check reports every evaluation carrying a `CITES_INPUT` edge or a named default whose scheme is unregistered or whose `evaluator` differs from the registration, every `method_defaults` name the method did not declare, and every retired `CITES_METHOD_INPUT` edge. `register_method` refuses an `accepts_evidence` argument. | Found in review of PR# 47: the sole-writer rule must be a criterion, not a sentence. |
| req-fedramp-20x-vdr-method-4 | Schemes Stay Apart | Implemented | No method's evaluation is read, counted or changed by a Search, collector or emitter working on another scheme. | `effective-8`. |
| req-fedramp-20x-vdr-method-6 | Defaults Are Named In A Column | Implemented | `register_method` requires `documented_defaults`. An evaluation whose value comes from a documented default names it in `method_defaults` for that factor, with no edge to the policy record, and reads as backed. A name the method did not declare, or a method that declared none, backs nothing. The column refuses an unknown factor, an empty list, a repeat or a non-list. | Raised by the coalfire method session in review of PR# 47. Was an edge per default to the policy record until v0.4.0, which made the records super-nodes (George, Q162a). |
| req-fedramp-20x-vdr-method-8 | The Configuration Is A Column | Implemented | An evaluation records the run configuration that produced it in `run_configuration_id` (a UUID) and `run_configuration_version` (a positive integer): both, or neither for a method with none, which a database constraint holds for every writer. Nothing draws an edge to the configuration. | George, Q162b. The pair constraint is from review of PR# 51. The stored id is validated as its text, so a service patch of the evaluation is not refused (`WORKAROUND(unified-systems-com/tap#1889)`, found by coalfire-method). |
| req-fedramp-20x-vdr-method-9 | The Per-Factor Edge Is Retired | Implemented | `CITES_METHOD_INPUT` stays declared and still accepts its old shape, so old rows can be read and deleted, but backs nothing; the check reports each one as `retired_input_edge`. | Q162c. A method deletes its own on its next rewrite. |
| req-fedramp-20x-vdr-method-5 | Backed PAIN Places An Incident | Implemented | In the incident Searches a backed `pain` is the evaluation's effective PAIN: a backed N2 or N3 leaves the internet-reachable Search, and a backed level below N5 leaves the non-internet-reachable one. | Lifts the v0 deferral for method results. Deadlines still apply the worst-case row (`req-fedramp-20x-vdr-partial`). |

### Network Reachability
----
RID: `req-fedramp-20x-vdr-reachability`

Status: `Implemented`

FedRAMP asks whether a vulnerability is internet-reachable (VER-EVA-EIR). The answer is about where the code runs: the exposure, its program, its container or its host. It is not a method's verdict. One record states one analyzer's conclusion about one such target. Any number of analyzers may write records, and one rule resolves them per exposure. A person is one more analyzer, and their basis goes in `analysis` (George, Q199: "199 yes to all"; Q201: "201 yes to all").

#### Implementation

Entity type `fedramp_20x_vdr__network_reachability`. Default dimensions `{"fedramp.rule": "vdr"}`.

| field | meaning |
| --- | --- |
| `analyzer` | Required, free text. Who or what concluded it. A person is `person:<username>`, their TAP username (Q201f). A tool or action uses its own name, such as `kev_epss`. Part of the identity. |
| `analyzer_key` | Required, free text. The analyzer's own identity for this conclusion. Part of the identity. |
| `reachable` | Required boolean. "Unknown" is never written: it is the absence of a record. |
| `analysis` | Required JSON object, unbounded (Q199a). The analyzer's basis in its own shape. The resolution never reads it. An empty object is accepted. |
| `analyzed_at` | `format: date-time`, required (Q201c). |

`NATURAL_KEY = ("analyzer", "analyzer_key")`. The key columns have no length bound (no assumed lengths; a bound needs George's approval first), and each carries a hash index, which has no row-size limit. An analyzer re-sends a record under its key when its conclusion changes, and history keeps the earlier values. Tombstoning withdraws a record. A tombstoned record or edge contributes nothing. Display name: `Reachability by <analyzer>`, cut to the name column.

**Targets: exactly one per record** (Q201d). These edges are shared with `likely_exploitability`. Each declares `sources` `[network_reachability, likely_exploitability]`, the plain identity and the default dimension.

| Edge | Target | Level |
| --- | --- | --- |
| `ANALYZES_EXPOSURE` | `fedramp_20x_vdr__vdr_exposure` | 1, most specific |
| `ANALYZES_PROGRAM` | `computing_core__program` | 2 |
| `ANALYZES_CONTAINER` | open: any node that runs an image, as `RUNS_IN_CONTAINER` | 3 |
| `ANALYZES_HOST` | `computing_core__host` | 4 |

A record with no live target edge, or with more than one, resolves for nothing, and the `vdr-analysis-check` `module` Search lists it (`analysis.analysis_problems`: `record_id`, `entity_type`, `analyzer`, `analyzer_key`, `targets`, `problem` `no_target` or `several_targets`).

**Evidence for audit** (Q201d). `CITES_ANALYSIS_EVIDENCE` runs from a record to a `compliance_core__compliance_evidence`. It carries no properties and has the plain identity. The resolution never reads it.

**An exposure's targets** (`analysis.exposure_targets`). Each level comes from the exposure's own edges:

- Level 1 is the exposure itself.
- Level 2 is the `OWNED_BY_PROGRAM` target.
- Level 3 is the `RUNS_IN_CONTAINER` target.
- Level 4 is the `OWNED_BY_HOST` target. For a program owner with no container, it is instead the host that runs the program (`<host> RUNS_PROGRAM <program>`, `reach-17`).

A container's own host is not a level (`req-fedramp-20x-vdr-reach-container-host`, Backlog).

**The resolution**, per exposure:

1. Gather the live records whose one target is one of the exposure's targets, named by that level's edge.
   - An exposure-level record lapses when the exposure last opened after its `analyzed_at` (Q201c).
   - Records at levels 2 to 4 describe their target and do not lapse.
2. Take the most specific level that has a record. Less specific levels are not read.
3. At that level the value is `true` if any record says `true`. Reachable wins among peers (Q199b).
4. With no record at any level the value is `None`, which every reader takes as reachable and not analyzed.

`tap_plugin.fedramp_20x_vdr.analysis.resolve_reachability(exposure_ids, *, db_alias)` returns, per exposure, `Resolution(value, level, record_ids, analyzers)`. It reads in bulk through `read_scope`, a fixed number of queries whatever the exposure count, never one per exposure. `factor_sources(exposure_ids, *, scheme, db_alias)` gives, per exposure and factor, `value`, `basis` (`record` or `None` for the two flags; `method` or `None` for `pain`), `level`, `record_ids`, `analyzers` and, for `pain`, `evaluation_id`.

**Trust.** The boundary is the same as for a method's inputs (`req-fedramp-20x-vdr-method`). A GRIFT writer can write a record, and the analyzer name is asserted. History and the check make misuse visible. Authenticated writes join `req-fedramp-20x-vdr-method-auth` (Backlog).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-reachability-1 | Keyed By Analyzer | Implemented | `(analyzer, analyzer_key)` is the key: two writes under one key are one node, and another analyzer with the same `analyzer_key` is another node. A write missing any of the five fields is refused, as is one whose `reachable` is not a boolean or whose `analysis` is not an object. | Q199a, Q201c |
| req-fedramp-20x-vdr-reachability-2 | Analysis Is Unbounded | Implemented | An `analysis` of several megabytes is stored unchanged, and so are key columns thousands of characters long. | Q199a |
| req-fedramp-20x-vdr-reachability-3 | Most Specific Decides | Implemented | A host-level `true` and an exposure-level `false` resolve to `false` at level `exposure`; a program-level `false` beats a container-level `true`. | Q199b |
| req-fedramp-20x-vdr-reachability-4 | Reachable Wins Among Peers | Implemented | Two container-level records, `true` and `false`, resolve to `true`, and `record_ids` names both. | Q199b |
| req-fedramp-20x-vdr-reachability-5 | No Record Is Reachable | Implemented | With no record, the value is `None`. Every Search, the report and `backed_factors` read it as reachable and not analyzed. | Q199b. |
| req-fedramp-20x-vdr-reachability-6 | Exposure Records Lapse On Reopen | Implemented | An exposure-level `false` written before the exposure last opened is not read. A host-level `false` of the same age is. | Q201c |
| req-fedramp-20x-vdr-reachability-7 | A Person Is An Analyzer | Implemented | A record with `analyzer` `person:alice` and a free-text basis resolves like any other, and needs no evidence edge to count. | Q199c, Q201f |
| req-fedramp-20x-vdr-reachability-8 | One Target | Implemented | The `vdr-analysis-check` `module` Search lists every record with zero or several live target edges, and the resolution ignores each one. | Q201d |
| req-fedramp-20x-vdr-reachability-9 | Evidence Is Audit Only | Implemented | Adding or removing a `CITES_ANALYSIS_EVIDENCE` edge never changes a resolution. | Q201d |
| req-fedramp-20x-vdr-reachability-10 | Tombstone Withdraws | Implemented | Tombstoning the only `false` record returns the exposure to `None`. | |
| req-fedramp-20x-vdr-reachability-11 | Bulk Read | Implemented | Resolving many exposures takes no more queries than resolving two. | |

### Likely Exploitability
----
RID: `req-fedramp-20x-vdr-exploitability`

Status: `Implemented`

FedRAMP's VER-EVA-ELX, recorded the same way as reachability (Q199d, Q201f). Methods read likely exploitability only from these records (Q201a), and no method computes it (Q202c). Where nothing else covers an exposure, the record comes from KEV and EPSS, through this plugin's `kev_epss_exploitability` action (`req-fedramp-20x-vdr-kev-epss`).

#### Implementation

Entity type `fedramp_20x_vdr__likely_exploitability`. Its fields, key, indexes, one target, evidence edge, lapse and trust are those of `network_reachability`, with `likely_exploitable` (a required boolean) in place of `reachable`. Display name: `Exploitability by <analyzer>`.

**Resolution** (Q201b, Q202b), per exposure:

1. Gather live records as for reachability, with the same exposure-level lapse.
2. **A `kev_epss` record is a fallback.** It counts only when no record from any other analyzer covers the exposure, at any level (exposure, program, container or host). A person's or another analyzer's record always beats it (George, Q202b: "yes").
3. Otherwise the most specific level that has a record decides, and `true` wins among peers.
4. With no record at any level, the value is `None`, read as likely exploitable and not analyzed.

`resolve_exploitability(exposure_ids, *, db_alias)` returns `Resolution(value, level, record_ids, analyzers)`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-exploitability-1 | Same Shape | Implemented | `likely_exploitability` passes `reachability-1` to `-11`, with `likely_exploitable` in place of `reachable` and "likely exploitable" in place of "reachable". | Q199d, Q201 |
| req-fedramp-20x-vdr-exploitability-2 | Others Beat kev_epss At Any Level | Implemented | Two exposure-level records, `kev_epss` `true` and `person:alice` `false`, resolve to `false`; `kev_epss` `false` and `scanner-x` `true` resolve to `true`. An exposure-level `kev_epss` `true` and a host-level `person:alice` `false` resolve to `false` at level `host`. A `kev_epss` record alone decides. | Q201b, Q202b |
| req-fedramp-20x-vdr-exploitability-3 | Methods Read Only Records | Implemented | `backed_factors` takes `likely_exploitable` from this resolution alone. No method's evaluation supplies it, and the evaluation carries no such column. | Q201a, Q202c |

### KEV And EPSS Exploitability
----
RID: `req-fedramp-20x-vdr-kev-epss`

Status: `In Development`

KEV and EPSS are published facts on `compliance_vulnerability` (compliance_core). Until Q201, `stackarmor_vdr` turned them into likely exploitability inside its own method. They now become one analyzer's records, read by every method, Search and report alike. The thresholds move with them, so stackarmor's results do not change (Q201a). The action lives in this plugin (George, Q202d: "yes"): it writes this plugin's own node type, reads this plugin's resolution and compliance_core's readings, and is VDR reasoning over the grid, which is an action's work.

#### Implementation

`tap_plugin/fedramp_20x_vdr/actions/kev_epss_exploitability/action.py` holds `KevEpssExploitabilityAction`. It is registered with `register_action("kev_epss_exploitability", ..., scope="fedramp_20x_vdr")`.

| Declaration | Value |
| --- | --- |
| `CONFIG_SCHEMA` v1 | Two fields, both required and neither with a default (explicit over silent). `epss_irv`: a number in `[0, 1]`, the threshold for an exposure whose reachability resolves reachable (`None` or `true`). `epss_non_irv`: a number in `[0, 1]`, the threshold for an exposure that resolves `false`. The plugin seeds no configuration. A boot record or an operator declares it. The playground declares `0.20` and `0.55`, stackarmor's values before Q201. |
| `SECRETS` | `NO_SECRETS`. It reads the grid only. |
| Overlap | Neither within nor across configurations: every configuration writes under the one analyzer name, so two runs would race on the same records. |
| One configuration | One per grid (George, Q217b, 2026-12-17: "b refuse"). Every configuration writes under the one analyzer name `kev_epss`, so a second would overwrite the first's records in turn. Core offers no hook that refuses a configuration at its creation, so the action refuses at validation: the configuration that may run is the first created live one (lowest UUIDv7 entity id), and the self-test and every run of any other fail before reading or writing anything, naming it. Deleting one leaves the other free to run. |
| `DEADLINE` | 30 minutes, approved by George on Q217a, 2026-12-17 ("217: a 30 min"), from measured runs (no arbitrary limits, as for `vdr_report`). Measured 2026-12-17 on synthetic grids (one finding and one vulnerability per open exposure, about 89% with both readings), full runs through the worker on a shared development machine: 1,000 exposures 10.4 s writing 886 records, then 0.7 s with nothing changed; 5,000 exposures 42.0 s writing 3,571, then 2.1 s; 20,000 exposures 120.7 s writing 13,338, then 6.3 s. |
| `self_test` | Validates the configuration and decides the first open exposure, writing nothing. |

**One run.**

1. Read the open exposures. Resolve their reachability (`resolve_reachability`).
2. Read each exposure's findings' `CONCERNS_COMPLIANCE_VULNERABILITY` vulnerabilities, with their `kev`, `kev_added`, `epss_score` and `epss_date`.
3. For each open exposure, compute `likely_exploitable`:
   - `true` when any vulnerability's KEV is `true`;
   - `true` when any `epss_score` is at or above the threshold. The threshold is `epss_irv` when reachability resolves reachable (`None` or `true`) and `epss_non_irv` when it resolves `false`;
   - `false` when every vulnerability has both readings and neither says likely;
   - otherwise a reading is missing, and the action writes **no** record (George, Q202a: "yes"). The exposure stays not analyzed, read as likely exploitable. No record is written only when a missing reading could change the answer: KEV true, or an EPSS score at or above the threshold, writes `true` even when the other reading is missing (George confirmed this reading, Q217c, 2026-12-17: "c yes").
4. Send each record whose value or basis changed, with `analyzed_at` the database's time at the run:
   - `analyzer` is `kev_epss`;
   - `analyzer_key` is the exposure's `providerTrackingId` (`vdr-exposure:` and the SHA-256 of its key, `report.records.tracking_id`), so the key is stable across reloads;
   - the edge is `ANALYZES_EXPOSURE`;
   - `analysis` is `{"kev", "kev_added", "epss_score", "epss_date", "vulnerability_ids", "reachability": {"value", "level", "record_ids"}, "threshold_name", "threshold_applied", "decided_by", "run_configuration_id", "run_configuration_version"}`, where `decided_by` is `kev`, `epss` or `both_below`.
5. Re-send the record of a reopened exposure even when it is unchanged, because the old one lapsed.
6. Tombstone its own records that no longer stand: the exposure closed or is gone, or a reading went missing. No other writer writes `kev_epss` records.
7. Keep, unchanged, the record of a superseded exposure: one that is `closed` and has a `SUPERSEDED_BY_EXPOSURE` edge (`req-fedramp-20x-vdr-supersession`). Nothing was remediated, and the report reads the record for when the replaced exposure's evaluation was complete, which anchors its successor's clocks. The record is not re-sent and its `analyzed_at` does not move. If the exposure reopens, the collector removes the edge and step 5 re-sends the record. A closed exposure with no edge is not superseded for this action, so one closed before the edge existed has already lost its record (Issue# 133 - fedramp-20x-vdr-tap).

An update or tombstone carries the version read. Writes are chunked as `req-fedramp-20x-vdr-chunked-write`, sends before withdrawals. The run report counts `open_exposures`, `records_sent`, `records_withdrawn`, `reading_missing` and `records_kept_superseded`.

**Order.** Schedule it after the exposure collector and after any reachability analyzer, and before the methods. A reachability record written after a run takes effect at the next run. Until then the record shows, in `analysis`, the reachability it used.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-kev-epss-1 | Registered, Explicit | Implemented | `kev_epss_exploitability` is registered under scope `fedramp_20x_vdr`. A configuration missing either field, or with a threshold outside `[0, 1]`, is refused, naming the field. | |
| req-fedramp-20x-vdr-kev-epss-2 | KEV Or EPSS | Implemented | KEV true gives `true`. With KEV false, EPSS 0.30 gives `true` on a reachable exposure and `false` on one that resolves `false`, under 0.20 and 0.55. With a reading missing and neither reading saying likely, no record is written; KEV true with EPSS missing, or EPSS at the threshold with KEV missing, writes `true`. | Q201a, Q202a, Q217c |
| req-fedramp-20x-vdr-kev-epss-3 | Analysis States The Inputs | Implemented | Every record's `analysis` holds the KEV flag, the EPSS score and date, the reachability used and the threshold applied. | Q201a |
| req-fedramp-20x-vdr-kev-epss-4 | Same As stackarmor Today | Approved for Development | On the playground grid, with the playground's configuration, the resolved likely exploitability of every open exposure equals stackarmor v0.9.11's `lev` for its row. | Q201a: "stackarmor's results don't change". Verified when stackarmor reads the records. |
| req-fedramp-20x-vdr-kev-epss-5 | Idempotent, Lapse-Aware | Implemented | A second run with nothing changed sends nothing. A reopened exposure is re-sent. A closed exposure's record, and one whose reading went missing, is tombstoned. | Q201c, Q202a |
| req-fedramp-20x-vdr-kev-epss-8 | A Superseded Exposure Keeps Its Record | Implemented | When an exposure closes superseded, the next run withdraws nothing for it: its record is live, with the version and `analyzed_at` it had, and the run counts it under `records_kept_superseded`. An exposure that closes with no `SUPERSEDED_BY_EXPOSURE` edge loses its record as before. A superseded exposure that reopens is re-sent. The report then gives the successor the predecessor's true completion time, not its `evaluated_at`. | Issue# 133 - fedramp-20x-vdr-tap. |
| req-fedramp-20x-vdr-kev-epss-6 | Others Still Win | Implemented | With a `person:` record `false` on an exposure, the action still writes its own record, and the exposure resolves `false`. | Q201b, Q202b |
| req-fedramp-20x-vdr-kev-epss-7 | One Configuration | Implemented | With two configurations, a run or self-test of the later one fails before any read or write, naming the first; the first runs. With the first deleted, the other runs. | George, Q217b. A refusal at creation needs a core hook that does not exist. |

### Timeframe Rows
----
RID: `req-fedramp-20x-vdr-timeframe`

Status: `Implemented`

FedRAMP states its deadlines as tables. The plugin seeds each cell of those tables as a `vdr_timeframe` row that cites the rule and the date the page was read, so a changed table is a changed seed file and a reader can check any row against the source.

#### Implementation

Entity type `fedramp_20x_vdr__vdr_timeframe`. `NATURAL_KEY = ("rule", "fedramp_class", "pain", "exposure")`. Default dimensions `{"fedramp.rule": "vdr"}`.

| field | meaning |
| --- | --- |
| `rule` | The FedRAMP rule: `VDR-TFR-PVR`, `VER-TFR-EVU` or `VER-TFR-MAV`. |
| `fedramp_class` | `a`, `b`, `c` or `d`; `all` where a rule does not vary by class (`VER-TFR-MAV`). |
| `pain` | `N2` to `N5` for `VDR-TFR-PVR` rows; `""` for rules that have no PAIN dimension (observed-empty: the rule has none). |
| `exposure` | `lev_irv`, `lev_nirv` or `nlev` for `VDR-TFR-PVR` rows (the table columns "LEV + IRV", "LEV + NIRV", "NLEV"); `""` otherwise. |
| `hours` | Positive integer. The interval in whole hours, so that class D's 12 hours and the days of every other cell share one unit. |
| `canon_cell` | The cell exactly as the page states it (`4 days`, `12 hours`). |
| `canon_read_at` | Date the page was read. |
| `canon_url` | The page the cell comes from. |

Seed content, 53 rows: 48 `VDR-TFR-PVR` cells (four classes, four ratings N2 to N5, three exposures), four `VER-TFR-EVU` rows (14, 7, 5, 2 days), and one `VER-TFR-MAV` row (192 days). The class A and class B cells are identical on the page as read and are both seeded; they are not merged. There is no row for `N0` or `N1`: the page lists neither (observed 2026-10-16, after N0 was added on 2026-10-05), and the plugin does not fill the gap.

The seed is a GRIFT bundle in `grift/`, imported by `import_plugin_grift`, and a test checks `hours` against `canon_cell` so a conversion error cannot pass.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-timeframe-1 | Keyed By The Cell | Implemented | `vdr_timeframe` declares the key above; re-seeding is a no-op. | |
| req-fedramp-20x-vdr-timeframe-2 | Fifty-Three Rows | Implemented | The seed holds exactly 48 PVR rows, 4 EVU rows and 1 MAV row. | |
| req-fedramp-20x-vdr-timeframe-3 | Hours Match The Canon | Implemented | For every row, `hours` equals `canon_cell` converted exactly (days times 24, hours as stated). | |
| req-fedramp-20x-vdr-timeframe-4 | No Invented Rows | Implemented | No row exists for `pain` of `N0` or `N1`. | |
| req-fedramp-20x-vdr-timeframe-5 | Rows Cite Their Source | Implemented | Every row carries a non-empty `canon_cell`, `canon_read_at` and `canon_url`. | |

### Worst-Case Semantics
----
RID: `req-fedramp-20x-vdr-effective`

Status: `Proposed`

The effective value of a factor is what every deadline and incident rule uses. It is derived where it is read and is never written to the evaluation.

#### Implementation

| input | effective value when the input is `null` |
| --- | --- |
| `likely_exploitable` | `true` |
| `internet_reachable` | `true` |
| `pain` | `N5` |
| class of the system | `d`, the strictest, in v0 |

**A factor counts only when its owner says so** (George, Q199 to Q202). A flag (`likely_exploitable`, `internet_reachable`) is its analysis resolution (`req-fedramp-20x-vdr-reachability`, `-exploitability`): `None` when no record covers the exposure, read as the worst case. PAIN is its method backing (`req-fedramp-20x-vdr-method-3`): a stored `pain` with no backing reads as `null`, that is, as N5, in every Search. Both are applied by `backed_factors` inside the one runner of each incident Search, so a page never shows two Searches to get the right answer (`req-fedramp-20x-vdr-incidents-6`). Method-backed PAIN places an exposure in the incident Searches (`-method-5`).

In a Search the null case is written as `IS NULL OR = <value>`; no stored column holds an effective value. The class in v0 is one input to the shipped Searches, declared as `$fedramp_class` with the default `d` where a Search input can carry a default, and as a literal in the Search otherwise. It is deliberately the single place to change when a node that records the class exists (`req-fedramp-20x-vdr-class`, Backlog). A Search says on its face that the class was assumed.

**Fail closed for the partly evaluated case.** An exact deadline for an evaluation with some factors set needs the timeframe row for its own effective values, which needs a default for null inside a lookup that Gryphon does not have today (`req-fedramp-20x-vdr-partial`, Backlog). Setting a factor must never take a finding out of the deadline Searches, so v0 applies the worst-case row (class D, N5, `lev_irv`) to **every** open exposure whatever its factors say. Observed in the four timeframe tables as read on 2026-10-16: every row and every column is non-decreasing as a factor is lowered (PAIN from N5 toward N2, exposure from `lev_irv` to `nlev`), so the worst-case row gives the earliest deadline any evaluation can have. It is a bound, never later than the true deadline. A Search lists every evaluation with at least one factor set and marks its deadline as the worst-case bound.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-effective-1 | Nothing Effective Is Stored | Proposed | No field of any node the plugin ships holds an effective or defaulted value. | |
| req-fedramp-20x-vdr-effective-2 | Null Reads As Worst Case | Proposed | In the shipped Searches an open exposure with no analysis record and no backed PAIN, evaluated or not, is treated as likely exploitable, internet-reachable, N5. | |
| req-fedramp-20x-vdr-effective-3 | Class Is Assumed Visibly | Proposed | The class input defaults to `d` and the shipped Searches that use it say so in their description. | Retired by `req-fedramp-20x-vdr-class-explicit` in the change that builds it, not before. |
| req-fedramp-20x-vdr-effective-4 | Setting A Factor Never Removes A Deadline | Implemented | An exposure with any factor set, backed or not, still appears in every deadline Search with the worst-case row applied, and is also listed in the "evaluated" Search with its deadline marked as the worst-case bound. | Closes the fail-open path found in review of the first draft. |
| req-fedramp-20x-vdr-effective-6 | Only Records And Methods Set A Factor | Implemented | In every Search, a flag is its analysis resolution and PAIN its method backing under every condition of `req-fedramp-20x-vdr-method-3`; anything else, a stored `pain` with no backing among them, reads as `null`. | Was "Backing Makes A Factor Count", with a person's evidence on an evaluation as the flags' source; rewritten for Q199 to Q202. |
| req-fedramp-20x-vdr-effective-8 | Searches Read One Scheme, Named | Implemented | Every shipped deadline, incident and summary Search and `backed_factors` take a required `scheme` with no default; a run without it is refused, naming the input. PAIN is read from the evaluation's `scheme` column, never from the `vdr.scheme` dimension; none mixes schemes. A node whose dimension disagrees with its column is still placed by its column. | George, Q198b: "198 yes to all". Was "default `max`". Comparing schemes is a Search over two schemes, not a side effect of one. |
| req-fedramp-20x-vdr-effective-7 | Raw Factors Are Not Answers | Proposed | Shipped pages, panels and Searches read the effective values only through the shipped Searches and resolutions; none reads a `vdr_evaluation` factor field, or a `network_reachability` or `likely_exploitability` boolean, directly. | A review item for every consumer. |
| req-fedramp-20x-vdr-effective-5 | Worst Case Is A Bound | Implemented | A test over the seeded rows shows that, for every class, lowering PAIN or moving the exposure from `lev_irv` toward `nlev` never shortens `hours`. | Observed property of the tables as read; the test fails if a future table breaks it. |

### VDR-Max Collector
----
RID: `req-fedramp-20x-vdr-collector`

Status: `Retired`

**Retired, removed outright with no deprecation release** (George, Q198: "198 yes to all"; Q198d). The open exposures are the roster of every Search, the report and emitters now (Q200), so an exposure no method has reached is still listed at the worst case; a person's conclusion is an analysis record (`req-fedramp-20x-vdr-reachability`, `-exploitability`). Pre-users: grids are reloaded. The text below is kept so traceability resolves; its run-report paragraph still holds for `vdr_exposures`.

The on-board method (`req-fedramp-20x-vdr-method`): the worst case for every open exposure, so the deadline and incident Searches and every other method have a reference to compare with. Definition of done: after the exposure collector and then this one have run, every open exposure has a `vdr_evaluation` of scheme `max` with `likely_exploitable`, `internet_reachable` and `pain` all `null`.

#### Implementation

A `tap_cares` collector (`tap_plugin/fedramp_20x_vdr/collectors/vdr_max/collector.py`, registered as `vdr_max` under scope `fedramp_20x_vdr`) that reads through Gryphon the open exposures and the evaluations of scheme `max`. For each open exposure with no `max` evaluation it emits one `vdr_evaluation` (the exposure's key, `scheme` `max`, the dimension `vdr.scheme: max`; every factor, `evaluator`, `evaluated_at` and `rationale` absent) and its `EVALUATES_EXPOSURE` edge, in one GRIFT batch; the edge names the exposure by natural key, so the collector handles no ids. A Gryphon query that matches nothing returns the bare empty envelope with no `rows` key (observed 2026-10-19), read as zero rows. Unlike other methods it never re-sends an existing `max` evaluation, because a person may set a factor on it with evidence and an upsert would blank it; an evaluation of another scheme does not count, and an evaluation of a closed exposure is left as it is.

**Residual risk, observed 2026-10-19.** A GRIFT node sent under an existing natural key replaces the row. The collector never sends a node for a key that already has a `max` evaluation; its read and submit are not atomic, so an evaluation a person wrote in the milliseconds between them would be blanked. It reads the existing set last to keep that window short, and the overwritten values remain in the node's history.

The collector needs no credentials and makes no external call.

**Run report.** Both derived collectors (`vdr_max` and `vdr_exposures`) report through core's run report (`req-tap-cares-run-report`, `req-tap-cares-run-conclusion` in `spec-tap-cares-run.md`). Each implements `run(self, ctx)` and declares no scopes, because it reads the grid, not an account, surface or stream of a source system; it declares no completeness surfaces either. Its summary, diagnostics (`RUN_STARTED`, `NOTHING_TO_DO`, `BATCH_SUBMITTED`, `UNKEYED_EXPOSURES` and the rest) and counts go on `ctx.report`, and its batches on `ctx.submit_grift`. A normal return concludes `complete`. A run that stops (`INCONSISTENT_READ`, `READ_SHAPE`, a refused batch) records an error diagnostic and raises, so the job closes `failed` / `error` with the diagnostic kept on its report. "Fails the run" in the criteria here means exactly that.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-collector-1 | Every Open Exposure | Retired | With exposures and no evaluations, after one run every open exposure has exactly one evaluation of scheme `max`, each with all three factors `null`; an exposure that is closed gets none. | Was every open linked finding; per exposure from 2026-11-29. |
| req-fedramp-20x-vdr-collector-2 | Idempotent | Retired | A second run emits nothing and changes no node. | |
| req-fedramp-20x-vdr-collector-3 | Never Overwrites | Retired | An evaluation with a factor, `evaluator` or `evaluated_at` set is not re-emitted by a later run. | |
| req-fedramp-20x-vdr-collector-5 | Writes Through GRIFT | Retired | The collector submits one GRIFT batch and aborts on rejection. | |
| req-fedramp-20x-vdr-collector-7 | Disagreeing Reads Stop The Run | Retired | If the set of connected evaluations holds a key the set of existing evaluations lacks, the run records `INCONSISTENT_READ`, fails and submits nothing; a Gryphon read that raises fails the run likewise. | Found in review of PR# 5. |
| req-fedramp-20x-vdr-collector-8 | Writes The max Scheme | Retired | Every evaluation the collector writes has `scheme` `max` and the dimension `vdr.scheme: max`, on the node and on its edge. | George ruled 2026-10-21. |
| req-fedramp-20x-vdr-collector-9 | Other Schemes Are Not Its Business | Retired | An evaluation of another scheme for the same exposure is not counted, reconnected or touched. | |
| req-fedramp-20x-vdr-collector-6 | Reconnects An Edge-Less Evaluation | Retired | A `max` evaluation of an open exposure that has no `EVALUATES_EXPOSURE` edge gets that edge and nothing else. | Every Search traverses the edge. |
| req-fedramp-20x-vdr-collector-10 | Reports Through The Run Report | Retired | A run with work closes `complete` / `complete` with no scopes declared (`scopes_declared` `none`), its summary naming what it submitted and its counts on the report; a run with inconsistent reads closes `failed` / `error` with `INCONSISTENT_READ` among the report's error diagnostics. Both collectors. | Cut over to the run report with tap#1447. |
| req-fedramp-20x-vdr-collector-4 | Unlinked Findings Skipped | Retired | An open finding with no vulnerability edge receives no evaluation. | Now a property of the reach (`reach-9`): such a finding has no exposure. |

### Chunked Write
----
RID: `req-fedramp-20x-vdr-chunked-write`

Status: `Implemented`

Core takes an advisory lock for every natural key a batch writes and holds them all until the batch commits, in a table of
about `max_locks_per_transaction × max_connections` slots. A run written as one batch therefore fails once the grid is big
enough, which the field met on the since-removed `vdr_max` and on stackarmor_vdr's method writer. So `vdr_exposures` and the
`kev_epss_exploitability` action write a run
in batches of at most `CHUNK_ROWS` (2,000) rows (nodes, edges and edge deletions), packed in order, each in its own GRIFT
document. GRIFT validates a whole document before it writes, so batches sharing one document would still be refused
together. The bound is the one George ruled for qualys's chunked write (qualys Q36b) and for stackarmor_vdr's (Q161a).
`WORKAROUND(unified-systems-com/tap#1348)` until core offers a chunked submit.

#### Implementation

`tap_plugin/fedramp_20x_vdr/chunking.py`: `pack` and `documents`. A group is the rows that must land together: a node and
the edges naming it by a batch-local ref (a new exposure and its edges; a new `kev_epss` record and its `ANALYZES_EXPOSURE`
edge). A reconnected edge, or a reopened or closed exposure node, is a group of one. A group is never split, so one over
the bound is a batch alone.

Every read and every closing decision is made before the first batch is sent, exactly as before. Only the writes are
split. `vdr_exposures` sends new exposures first, then reopened ones, then closed ones, packing the closes apart so no batch holds both. A refused batch raises and stops
the run. What committed stays, since each batch holds true statements, and the next run's comparison with the held exposures
sends the rest. Because closes go last, a run that fails part-way leaves an exposure open (the worst case) rather than one
closed, which an emitter would report as remediated. A close and its `SUPERSEDED_BY_EXPOSURE` edges are one group, so a
superseded close never commits without its mark. For a while, new exposures may be open beside ones the reach no
longer holds; the next complete run closes those.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-chunked-write-1 | Bounded, Ordered, Never Split | Implemented | `pack` keeps every group exactly once and in order, never puts more than the bound in a chunk unless one group is bigger, and never splits a group, so every ref an edge names is in its own batch. | `tests/test_chunked_write.py::TestPacking`. |
| req-fedramp-20x-vdr-chunked-write-2 | One Document A Batch | Implemented | A run whose writes exceed the bound submits several GRIFT documents of one batch each, lands the same result as one batch would, and names the batch count in its summary; a second run with nothing changed emits nothing. | Against v0.3.0's collectors the end-to-end tests fail `assert 1 == 3`. |
| req-fedramp-20x-vdr-chunked-write-3 | Closes Last | Implemented | `vdr_exposures` sends its new and reopened exposures before any closed one, and no batch holds both a close and an opening, so a close is written only after every opening batch has committed. | A failure fails toward open, the worst case. The sections are packed apart (Grok on PR #49). |
| req-fedramp-20x-vdr-chunked-write-4 | A Refused Batch Stops The Run And Keeps What Committed | Implemented | A batch refused at validation or while writing fails the run; the batches before it stay on the grid, and the next run sends only what is still missing. | Each document is validated and applied on its own. |

### Coverage Snapshot Collector
----
RID: `req-fedramp-20x-vdr-coverage-snapshot`

Status: `Implemented`

The classification mapping (`req-compliance-core-dimension-mapping`) says how much of the inventory carries the data classification it should, and an auditor wants that figure over time, not once. This plugin records it. A second derived collector, `coverage_snapshot`, runs the coverage Searches on a schedule and stores each one's rows as a `compliance_search_snapshot` (`req-compliance-core-search-snapshot`). The plugin owns this because the coverage figure is what its VDR work reports against; the Search it records belongs to the demo project and is seeded there.

#### Implementation

`tap_plugin/fedramp_20x_vdr/collectors/coverage_snapshot/collector.py` holds `CoverageSnapshotCollector`, a subclass of `tap_plugin.compliance_core.collectors.search_snapshot.SearchSnapshotCollector` (`req-compliance-core-search-snapshot-collector`) that sets two attributes and nothing else:

| attribute | value |
| --- | --- |
| `SOURCE` | `fedramp_20x_vdr` |
| `SEARCH_ENTITY_IDS` | `("01a15b2f-df3b-7569-bf22-9ead3f816b84", "01a15fdf-61ef-710d-b5d3-e3a7ae238a40")`: the playground's classification-mapping summary Search and its responsibility-coverage summary Search, both `dimension-mapping-summary` |

It is registered in `apps.py` under scope `fedramp_20x_vdr` and key `coverage_snapshot`, beside `vdr_exposures`, with a name and description. It reads the grid and calls no outside service, so it needs no credential and no call ceiling.

The two Search ids are hard-coded in the subclass for the demo (ruled by George 2026-10-20). Each id is minted once and is the entity id the playground's seed gives that Search (`req-rampart-20x-playground-snapshot-search`, `req-rampart-20x-playground-inventory-coverage`); the two must never differ. If a Search is not on the grid the base class fails the run with an error naming the id and writes nothing, so a deployment without the playground shows a failed run, not a bad snapshot. The plugin depends on the first compliance_core release that ships the base class, and `depends_on` and the dependency floor rise to it.

The collector is scheduled by a `Schedule` node with cron `0 * * * *` (hourly, UTC) that targets its `Collector` node; the Schedule is seeded by the playground, not by this plugin, because the cadence is a demo decision (`spec-tap-cares-scheduler.md`).

#### Development

This is the first collector of the "run a Search on a schedule and keep the result" pattern. It is deliberately a subclass of a few lines: the pattern is reused for other reports before the demo, each as another subclass in the plugin that owns the report. Collectors cannot yet carry per-instance configuration, so the Search is named in code; when they can, the id moves to data.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-coverage-snapshot-1 | Subclass Of The Base | Implemented | `CoverageSnapshotCollector` subclasses `SearchSnapshotCollector`, sets `SOURCE` to `fedramp_20x_vdr` and `SEARCH_ENTITY_IDS` to the two ids above, and defines no `run()` of its own. | |
| req-fedramp-20x-vdr-coverage-snapshot-2 | Registered | Implemented | `coverage_snapshot` is registered under scope `fedramp_20x_vdr` at `ready()`, with a name and a description, and reconciles to one `Collector` node. | |
| req-fedramp-20x-vdr-coverage-snapshot-3 | One Snapshot Per Search Per Run | Implemented | On a grid holding both Searches, one run writes one `compliance_search_snapshot` per Search, each with `source` `fedramp_20x_vdr` and an edge `CAPTURES_SEARCH` to its Search, and a second run writes two more, not replacements. | |
| req-fedramp-20x-vdr-coverage-snapshot-4 | Missing Search Fails Clearly | Implemented | On a grid without the Search the run fails with an error naming the id and writes nothing. | |
| req-fedramp-20x-vdr-coverage-snapshot-5 | Same Ids As The Seed | Implemented | Each id in the subclass equals the entity id the playground's seed gives its Search; a test in this plugin pins the id, which shows a change made here. | The pin is one-sided: the playground is a separate repository, so a change to its seed is not seen by this test. Drift there is caught by the hourly run failing with the id named (criterion 4), and the playground's own tests should pin the same literal, which is that repository's requirement to record, not this one's. |
| req-fedramp-20x-vdr-coverage-snapshot-6 | Dependency Floor | Implemented | `depends_on` for `compliance_core` and the dependency floor name the first release that ships `SearchSnapshotCollector`. | |

### Finding Reach
----
RID: `req-fedramp-20x-vdr-reach`

Status: `Implemented`

A method that scores a finding by what its asset needs has to know which asset the finding belongs to. This requirement ships that answer once, so every method plugin (the first is `stackarmor_vdr`) reuses it and none re-derives it. It names the owner of each open finding and the programs involved, and ships the one reduction every method with a confidentiality, integrity and availability requirement (CR, IR, AR) needs. It reads no profile and scores nothing: what a program needs is the method's own stamp, held by the method plugin, so adding a method changes no node or edge that describes the system (ruled by George, 2026-10-21).

The unit is one **finding on one owner**. A finding is already one vulnerability on one component of one image, so the reach merges nothing across components: a package on two programs is two rows (ruled by George, 2026-10-20).

**The ownership rule.** A package the grid can tie to a program belongs to that program. Everything else belongs to the container, with all of the container's programs involved. Nothing the grid cannot tie to a program is ever treated as not in use (ruled by George, 2026-10-21): the default maximises, and only added evidence, an edge, lowers it.

#### Implementation

**Where the finding was found.** A finding with a `FOUND_ON_COMPLIANCE_TARGET` edge (`compliance_core`, finding to any node) is on the nodes that edge names and nowhere else (George chose option a of atc2 Q7 ("compliance_core declares a found-on edge from finding to where it was found, open on the target side; each scanner writes it"), 2026-12-10, recorded in `handoffs/2026-12-10-stackarmor-vdr/RULING.md`). A target that is a `computing_core__host` is the host the rows hang from, whether or not the grid holds its `INSTALLS_PACKAGE` edge to the package: the scanner saw it there. A target of any other type (a scanner's own host record, for one) yields one row with no owner that names it in `found_on_id` and `found_on`. A finding with a found-on edge never fans out, so a package node shared by many hosts never credits one host's finding to another, and a finding with no carrier still reaches its host, with no component. A finding with **no** found-on edge (Grype, whose findings are keyed by vulnerability and package and name no host) keeps the fan-out to every host that installs its package (George chose option a of atc2 Q11 ("a finding with no found-on edge (Grype) keeps fanning out to every host that installs the package"), 2026-12-10, recorded in `handoffs/2026-12-10-stackarmor-vdr/RULING.md`). Which scanners write the edge is theirs: George, Q14, 2026-12-10: "tenable update can be backlogged, qualys is the critical path for the current work. anchore can be backlogged too." (recorded in `handoffs/2026-12-10-stackarmor-vdr/RULING.md`); the reach stays generic, so a later writer needs no reach change.

**Owner on a host.** On each host a row comes from, ownership is decided per runner: each container that runs the host as its image (`<container> RUNS_IMAGE <host>`), or the host itself when no container does, so a VM host owns its findings with no container needed. A container that runs an image index also runs each platform image that index lists (`<index host> INDEXES_PLATFORM_IMAGE <platform image host>`, computing_core), at any depth of index: a runtime reports the index it pulled and a scanner the platform image it analysed, so without this a finding on the platform image reaches no container (`reach-19`). Programs and containers refine the owner and are never required.

**Owner by program.** A package is shared by every host that installs it (a package is keyed by ecosystem, distro, name and version, since `computing_core` 0.15.0), so ownership is decided per runner: for each runner on the row's host, a program owns the package only if that runner runs the program (through `RUNS_PROGRAM`, followed program to program) and the package is reachable from the program's root package. The root is the target of the program's `RUNS_PACKAGE` edge (`req-computing-core-program-package`, released in `computing_core` 0.10.2); the rest is the closure along `REQUIRES_PACKAGE`, followed to any depth. A program with several roots owns the union. A package owned by two programs gives two rows. Read 2026-10-20 in the corpus `tap-web` SBOM: the closure from `tap` is 43 pypi packages, and no pypi package depends on an apk package, so a program's closure never includes system packages.

**Owner by container or host.** A package outside every program's closure belongs to the runner: each container that runs the row's host as its image, or the host itself when no container does (with no found-on edge, the hosts are those that install it: `<host> INSTALLS_PACKAGE <package>`). The container's programs are the targets of `RUNS_PROGRAM` from the container, followed through `RUNS_PROGRAM` from a program to a program (a container runs gunicorn, and gunicorn runs tap-web). The programs an operating system holds (`req-computing-core-runtime-edges-4`) are not the container's programs for this purpose: they carry no profile by nature, so counting them would make every container High.

**A library.** A finding on a library with a found-on host belongs to the runner's programs that load it, else to the runner. With no found-on edge it belongs to the programs that `LOADS_LIBRARY` it, one row each. A library no program loads has no container route in the grid (the vocabulary has no host-to-library edge) and yields one row with no owner and no programs, so the gap shows. A package's `SHIPS_LIBRARY` is not followed in this version.

**The row.** `finding_id`, `vuln_id`, `component`, `component_id` (the carrier node, so two components of one name stay two rows), `owner_kind` (`program`, `container`, `host` or `none`), `owner_id`, `owner`, `container_id` and `container` (the container that runs the row's host as its image, carried even when the owner is a program; null for a host owner, for a program a host runs directly, and for `none`), `host_id` and `host` (the host the row is on: the found-on host, or with no found-on edge the host that installs the package; for a container row, the image host; null for `none`), `found_on_id` and `found_on` (a found-on target that is not a host, on its `none` row; else null), `no_owner_reason` (why a `none` row has no owner, `req-fedramp-20x-vdr-reach-18`; null on an owned row), and `programs`, the list of `{id, name}` of every program involved (the owner alone for a program, the runner's programs for a container or host, empty for `none`). The VEX join (`req-fedramp-20x-vdr-vex`) adds `vex`, `vex_stream` and `vex_unjoined_reason`; `binary`, the `{id, name, version}` of a package carrier (null for any other); and `source_stream`, `source_route` and `source_unknown_reason`, the row's source package stream when the grid states it, how, or why not (`req-fedramp-20x-vdr-exposure-8`, `-9`). The rows stay one per finding per component: a source exposure is made from them by the exposures, not by the reach. Open findings with a `CONCERNS_COMPLIANCE_VULNERABILITY` edge only, the set the VDR-max collector covers.

**The reduction.** `reduce_profiles(profiles)` in `tap_plugin/fedramp_20x_vdr/levels.py` takes a list of `(cr, ir, ar)` triples, each value `low`, `medium` or `high` or `None`, and returns one triple: per objective, the highest value, in the order low, medium, high. A `None`, and an empty list, count as high: an unclassified program raises the result, the fail-safe of the stair-step. The method reads each program's profile from its own stamp and calls the reducer; a method with another profile shape ignores it.

**For method plugins.** A method evaluates the exposures, which are the reach's rows kept (`req-fedramp-20x-vdr-exposure`). The reach stays a public function, `tap_plugin.fedramp_20x_vdr.searches.reach.reach_rows(inputs, *, db_alias)`, and a `module` Search runner over it. A method plugin imports the function, so the two plugins read the grid once and agree on the owner. Both read through `tap_grid.gryphon.read_scope` with the caller's `db_alias`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-reach-1 | One Row Per Finding And Owner | Implemented | A finding owned by two programs yields two rows; nothing is merged across programs, containers or components. | Ruled by George, 2026-10-20. |
| req-fedramp-20x-vdr-reach-2 | A Program Owns Its Closure | Implemented | In a container that installs the package and runs the program, a package reachable from the program's `RUNS_PACKAGE` target along `REQUIRES_PACKAGE`, at any depth, belongs to that program; a program with two roots owns both closures. A program that another container runs does not claim the package in this one; there the package falls to the container (`reach-3`). | Drawn for the seed in the playground; the parser draws none. |
| req-fedramp-20x-vdr-reach-3 | The Rest Belongs To The Runner | Implemented | A package outside every closure yields a row owned by the runner on the row's host: each container that runs the host as its image, with the container's programs involved, or the host itself when no container does. With no found-on edge the row's hosts are every host that installs the package. | Ruled by George, 2026-10-21; the host runner and the fan-out for findings with no found-on edge added for SAV-1: George chose option a of atc2 Q11 ("a finding with no found-on edge (Grype) keeps fanning out to every host that installs the package"), 2026-12-10, recorded in `handoffs/2026-12-10-stackarmor-vdr/RULING.md`. |
| req-fedramp-20x-vdr-reach-4 | Unmarked Is Never Not In Use | Implemented | No row is dropped because a package has no program or container edge; only a program edge moves a package from the container or host to its program. With no programs and no containers on the grid, every package-carried finding with a found-on host reaches that host. | The stair-step rule. SAV-1 V3. |
| req-fedramp-20x-vdr-reach-5 | Operating-System Programs Do Not Count | Implemented | A program held by an operating system through `RUNS_PROGRAM` is not one of a container's programs. | Otherwise every container would be High. |
| req-fedramp-20x-vdr-reach-6 | A Library Follows Its Loaders | Implemented | A finding on a library yields a row per program that loads it; a library no program loads yields one row, `owner_kind` `none`, with no programs. | |
| req-fedramp-20x-vdr-reach-7 | Programs Are Returned | Implemented | Every row carries the full list of programs involved, so a method can read a profile for each and reduce them. | |
| req-fedramp-20x-vdr-reach-8 | The Reduction Fails Safe | Implemented | `reduce_profiles` returns the per-objective maximum in the order low, medium, high, and a `None` entry or an empty list counts as high. | A pure function. |
| req-fedramp-20x-vdr-reach-9 | Open Linked Findings Only | Implemented | A resolved finding, or one with no vulnerability edge, yields no row. | The set of `req-fedramp-20x-vdr-collector-1`. |
| req-fedramp-20x-vdr-reach-10 | No Profile In The Base | Implemented | The plugin reads no stamp, dimension or catalog and ships no profile node, archetype or asset dimension; it adds nothing to a node or edge that describes the system. | Ruled by George, 2026-10-21: a method's stamp lives in the method's plugin. |
| req-fedramp-20x-vdr-reach-11 | The Runner Stores Nothing | Implemented | The runner writes no node or edge. Its rows are kept as exposures only by the exposure collector (`req-fedramp-20x-vdr-exposure-collector`). | Reworded 2026-11-29: an exposure names its owner by reference; no effective profile is stored (`effective-1`). |
| req-fedramp-20x-vdr-reach-12 | Read Rules | Implemented | The runner reads through `tap_grid.gryphon.read_scope` with the caller's `db_alias`, and a tombstoned node contributes nothing. | As `dimension-coverage` in `compliance_core`. |
| req-fedramp-20x-vdr-reach-13 | Importable And Keyed | Implemented | `reach_rows` is importable and the runner is registered as `tap_plugin.fedramp_20x_vdr.searches.reach:vdr-reach`. | The instance's Search pins this literal. |
| req-fedramp-20x-vdr-reach-15 | Container And Host Are Carried | Implemented | Every row carries `container_id`, `container`, `host_id` and `host`, including a row whose owner is a program, so one finding on one package in two containers is two rows even when the same program owns it in both; a row with `owner_kind` `none` carries them null. | The uniqueness of 'one row per finding per owner' (`reach-1`) rests on them. `host_id` added for SAV-1, so a method can find a row's host profile. |
| req-fedramp-20x-vdr-reach-16 | Found Where It Was Found | Implemented | A finding with a `FOUND_ON_COMPLIANCE_TARGET` edge yields rows only for its targets: a `computing_core__host` target is the row's host (with or without an `INSTALLS_PACKAGE` edge); any other target yields one `none` row naming it in `found_on_id`. It never fans out across the hosts that share its package. SAV-1 V1: one finding on host-a, with the package also on host-b, is one row on host-a. V2: a second finding on host-b makes two rows, never four. V4: the row count equals the finding count. A VM finding is never credited to a container whose image installs the same package node. | George chose option a of atc2 Q7 ("compliance_core declares a found-on edge from finding to where it was found, open on the target side; each scanner writes it"), 2026-12-10, recorded in `handoffs/2026-12-10-stackarmor-vdr/RULING.md`. Fixes the cross-crediting found in the verification of fedramp-20x-vdr-tap#68. |
| req-fedramp-20x-vdr-reach-17 | A Host Owns With No Container | Implemented | On a host that no container runs as its image, the host is the runner: a program it runs (through `RUNS_PROGRAM`) owns a package in its closure, else the host owns the row (`owner_kind` `host`, `container_id` null) with its programs involved. A found-on image host is owned by the containers that run it, as before. | SAV-1 (fedramp-20x-vdr-tap#68). |
| req-fedramp-20x-vdr-reach-19 | An Index Runs Its Platform Images | Implemented | A container that runs an image index owns the findings on the platform images that index lists (`INDEXES_PLATFORM_IMAGE__computing_core`, index host to platform image host). The row's host is the platform host, where the finding is, and its container is the container that runs the index; this holds for a found-on platform host and for the `INSTALLS_PACKAGE` fan-out, and each platform of one index reaches the container. An index that lists an index is followed to any depth, and a cycle ends the walk. A platform image no index lists keeps `reach-17`: the host itself, no container. Equal digests are one host and need no edge. | ANCHORE-2; owner ruling D2c (2026-12-13). The edge ships in computing_core 0.16.1 (`req-computing-core-image-index`) and is written only from evidence. fedramp-20x-vdr-tap#97. |
| req-fedramp-20x-vdr-reach-18 | A No-Owner Row Says Why | Implemented | Every `none` row carries `no_owner_reason`, an open vocabulary whose documented values are: `found_on_not_a_host` (found on a node that is not a `computing_core__host`), `no_host_record` (a package no host installs, or a library no program loads), `carrier_not_followed` (a carrier that is neither a package nor a library, such as a scanner's own host record, with no found-on edge; its usual cause is a scanner host with no software inventory) and `no_carrier` (neither a carrier nor a found-on edge). An owned row's reason is null. A reader treats any other value as a reason it does not know. | atc2's call, Q-r6a (2026-12-11): no separate `no_software_inventory` value, since telling it apart would guess from the carrier's install count. stackarmor-vdr-tap#66 (SAV-6), fedramp-20x-vdr-tap#71 V2 (SAV-4). |
| req-fedramp-20x-vdr-reach-14 | Dependency Floor | Implemented | The manifest names `requires_tap = ">=0.10.0-rc.1"`, and `depends_on` and the dependency floor name `compliance_core` 0.10.0 (`compliance-core-tap>=0.10.0,<0.11`) and `computing_core` 0.17.0 (`computing-core-tap>=0.17.0,<0.18`): each is that plugin's release on tap 0.10, and an earlier one cannot boot there. What the earlier floors were for: `compliance_core` 0.9.9 was the first release whose VEX statement carries `binary_packages`, which the source exposure reads (`req-fedramp-20x-vdr-exposure-8`; 0.9.4 shipped `FOUND_ON_COMPLIANCE_TARGET`, `reach-16`, and 0.9.6 the `withdrawn` finding status), and 0.9.10 the first with the exception register and profile pages (`req-fedramp-20x-vdr-page-exceptions`); for `computing_core`, `RUNS_PACKAGE` first shipped in 0.10.2, 0.13.0 is the first release that keys `program` (`req-fedramp-20x-vdr-exposure`), 0.14.1 ships `package_stream` and 0.14.2 lands rpm source packages, both of which the VEX join reads (`req-fedramp-20x-vdr-vex`), 0.15.0 and 0.16.0 key `package` and `source_package` by `distro`, and 0.16.4 is the first that exports `OPERATING_SYSTEM_VERSION_UNKNOWN`. | Floor raised from 0.10.2 on 2026-11-29 (Q151); to 0.13.1 on 2026-12-07 (tap#1760). `compliance_core` raised to 0.9.4 on 2026-12-10 (fedramp-20x-vdr-tap#68). `computing_core` 0.14.x accepted on 2026-12-11 (tap#1760), and the floor raised to 0.14.2 the same day for the VEX join (`req-fedramp-20x-vdr-vex`). Raised to 0.16.1 on 2026-12-13 (`<0.17`): 0.15.0 keys `package` and 0.16.0 keys `source_package` by `(ecosystem, distro, name, version)` (Q95/Q96), so a package's component reference now carries `distro`. `compliance_core` raised to 0.9.9 on 2026-12-17 for `binary_packages` (Q197; the CI pin equals the floor, Q187b). All three raised for tap 0.10 on 2026-12-30 (tap#1760): tap to 0.10.0-rc.1, `compliance_core` to 0.10.0 and `computing_core` to 0.17.0 (`<0.18`). |

### Vendor VEX Statements
----
RID: `req-fedramp-20x-vdr-vex`

Status: `Implemented`

A vendor's VEX statement says whether a vulnerability affects its package. `compliance_core` keeps the statement as a claim and not as a decision: it carries no approver and no expiry (`req-compliance-core-vex-statement-7`). It scopes the statement to a `computing_core__package_stream` through `SCOPED_TO_COMPLIANCE_VEX_PRODUCT`. A stream is a binary or source package name as one distribution release ships it from one repository, at every version. `computing_core` leaves the join from a host's installed package to its stream to the reader (spec-computing-core-v0, `package_stream`). This requirement is that join for the reach, and what the VDR does with what it finds.

Today the statements come from `vuln_mosaic` (v0.12.1, Amazon Linux's per-CVE data) and, next, from its CSAF 2.0 reader (Amazon's CSAF VEX feed). Each statement scopes to one stream `{ecosystem: "rpm", distro: <platform token>, repository: <purl repository_id, else "core">, name: <SOURCE package name>}`. That is true for every status, `fixed` included, and no statement carries a version (anchore-ae, 2026-12-11).

**Mark and cite only** (George chose option a of atc2 Q39a, "39 yes to all your recommendations", 2026-12-11): a statement is cited on the row and in the report, and changes nothing else. An exposure a vendor calls `not_affected` stays an exposure. It keeps its key, its evaluation and its disposition, until a person approves a `not-affected` `compliance_exception` that cites the statement (`CITES_COMPLIANCE_VEX_STATEMENT`). The disposition table (`req-fedramp-20x-vdr-mapping`) already reads that exception, so the statement reaches the disposition only through a decision someone made. A `fixed` statement is cited with its advisory, and the scanner's finding stays the authority on whether the host is still vulnerable (Q39b option a). Comparing versions is Backlog `req-fedramp-20x-vdr-vex-fixed-version`.

#### Implementation

**The join**, in `tap_plugin/fedramp_20x_vdr/searches/vex.py`, one function `vex_for(rows, *, db_alias)` that `reach_rows` calls last. A row is joined only when its carrier is a `computing_core__package` and its host is known (`host_id`). Each part of the stream key comes from the grid:

| Stream field | From |
| --- | --- |
| `ecosystem` | The package's `ecosystem`. |
| `distro` | The host's `computing_core__operating_system` (`<host> RUNS_OPERATING_SYSTEM <os>`), its `(os_id, version_id)` looked up in `DISTRO_TOKENS` (below). |
| `repository` | The package purl's `repository_id` qualifier, else `"core"` (Q39d option a). The default is a documented guess: a package from an opt-in repository whose purl does not say so (on Amazon Linux 2, `kernel-5.10` is a stream of its own) matches the `core` stream's statements and not its own. |
| `name` | The source package's `name` through `<package> DERIVES_FROM_SOURCE_PACKAGE <source_package>` (Q39c option a; for rpm since computing_core 0.14.2, Issue# 139 - computing-core-tap). With no such edge, the source whose current `fixed` statement for the row's vulnerability names the package in `binary_packages` (`vex-10`). Else the package's own `name`. |

**`DISTRO_TOKENS`**, a documented, open table in `vex.py` (Q39e option a), from `(os_id, version_id)` to the token a statement writer uses as `distro`. The documented rows are `("amzn", "2018.03")` → `amzn1`, `("amzn", "2")` → `amzn2` and `("amzn", "2023")` → `amzn2023`. A row is added when a new release or statement source needs one, by a reviewed PR that names the writer's own spelling as its evidence. An operating system the table does not hold matches no statement, and the row says so. `computing_core` does not limit a host to one `RUNS_OPERATING_SYSTEM` edge. A host whose live operating systems do not all map to one token therefore joins nothing, and the row says so. That covers two tokens, and a mapped operating system beside an unmapped one. A host whose several operating systems all map to one token joins that token. A package that draws `DERIVES_FROM_SOURCE_PACKAGE` to more than one source name also joins nothing, rather than picking one source's statements.

**The statements.** For the row's stream, every `compliance_core__compliance_vex_statement` with `state` `current` that has a live `SCOPED_TO_COMPLIANCE_VEX_PRODUCT` edge to that stream and a live `ASSESSES_COMPLIANCE_VULNERABILITY` edge to the row's vulnerability. A `withdrawn` statement is never read. A statement withdrawn after one run therefore drops off the row at the next read, and the history keeps what was cited before.

**The row** gains three fields:
- `vex`: a list, sorted by `(source, source_key)`, of `{statement_id, source, author, status, justification, action_statement, stated_at, locator}`. It holds every current status, empty when none matches.
- `vex_stream`: the joined stream key, or null.
- `vex_unjoined_reason`: null when the stream was joined. Otherwise one value of an open vocabulary:
  - `not_a_package`: the carrier is a library or other node;
  - `no_host`: the row has no host;
  - `no_operating_system`: the host runs no `computing_core__operating_system`;
  - `distro_version_unknown`: every live operating system the host runs has computing_core's reserved `version_id` `OPERATING_SYSTEM_VERSION_UNKNOWN` (`req-computing-core-operating-system-6`): its writer knew the distribution and was not told the release, so no stream is chosen. Read before `DISTRO_TOKENS` (George, Q245 c, 2026-12-18; QLY-12);
  - `distro_not_mapped`: no live operating system's `(os_id, version_id)` is in `DISTRO_TOKENS`;
  - `distro_ambiguous`: its live operating systems do not all map to one token;
  - `source_ambiguous`: the package is drawn to more than one source package name.

**The source package** (`req-fedramp-20x-vdr-exposure-8`, `-9`; George, Q197, 2026-12-17). The same join names the row's source stream, which the exposures key a source exposure on:
- `binary`: `{id, name, version}` of the package carrier; null when the carrier is not a package.
- `source_stream`: `{ecosystem, distro, repository, name}` of the source, or null. The first three are the row's own (the host's token, the package's ecosystem and repository), and the name comes from one of two routes, in `source_route`:
  - `derives_from_source`: the package draws `DERIVES_FROM_SOURCE_PACKAGE` to one source name.
  - `fixed_statement_binaries`: the package draws no such edge, and the current `fixed` statements for the row's vulnerability whose `binary_packages` names the package (compliance_core 0.9.9, written by vuln_mosaic 0.14.2, `req-vuln-mosaic-csaf-vex-11`) are all scoped to one stream with the row's ecosystem, distro token and repository.
- `source_unknown_reason`: null when the source is known. Otherwise a `vex_unjoined_reason` value (a source stream needs a package, a host and one token too), or one of:
  - `binary_ambiguous`: two sources' statements name the package;
  - `source_conflict`: the edge's source and the statements' source differ;
  - `no_source`: neither route applies.

A binary is paired with its source only in one `vendor_fix` entry at one version-release (`req-vuln-mosaic-csaf-vex-11`). The pairing is a fact about a fix release, so it is read only from the statement for the row's own vulnerability, and never carried to another vulnerability or another distro token. A `withdrawn` statement, a status other than `fixed`, and a `null` or empty `binary_packages` name nothing. When the source is known, `vex_stream` is the source's stream, so a source exposure cites its source's statements. When the edge and a statement conflict, the join reads the edge's source, as before.

`vex`, `vex_stream` and `vex_unjoined_reason` are not part of the exposure's natural key, so a statement arriving or withdrawn mints, closes and changes no exposure through them. A current `fixed` statement's `binary_packages` can change a row's `source_stream`, and with it the row's exposure: that is the one way a statement re-keys an exposure (`req-fedramp-20x-vdr-exposure`, "What re-keys an exposure").

**The report.** `exposure_facts` reads the same join at `generated_at`. For each current statement, whatever its status (`not_affected`, `affected`, `fixed`, `under_investigation`, or a value a writer adds later), `supplementaryRiskInformation` adds one entry to its allowlist (`req-fedramp-20x-vdr-mapping`; George answered atc2 Q40 "40  yes", 2026-12-11):
- `vendor statement: <author> says <status>`;
- then `, <justification>` when the statement has one;
- then for `fixed`, the advisory ids from `action_statement`.

The text passes through the screen like every other text (`req-fedramp-20x-vdr-mapping-11`). The disposition, the rating and the document a record goes to are unchanged by a statement.

**Readers.** A method plugin reads `vex` from the reach row and decides nothing from it alone. `stackarmor_vdr` shows the current statements in its walk-through, and its PAIN, factors and profile are unchanged by them (Q39f option a; Issue# 73 - stackarmor-vdr-tap).

**Floors.** `computing_core` rises to 0.14.2: 0.14.1 is the first release with `package_stream`, and 0.14.2 is the first that lands rpm source packages (`DERIVES_FROM_SOURCE_PACKAGE` from the purl `upstream` or the stated source rpm, Issue# 139 - computing-core-tap), so an rpm binary joins its source's stream. `compliance_core` rises to 0.9.9, the first release whose statement has `binary_packages` (`req-compliance-core-vex-statement-12`); it has shipped the statement itself since 0.9.2. Both floors have risen since; the current ones are in `req-fedramp-20x-vdr-reach-14`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-vex-1 | Stream From The Host | Implemented | A package-carried row on an `amzn` `2023` host with no source package and no `repository_id` joins stream `{rpm, amzn2023, core, <package name>}`. With a `DERIVES_FROM_SOURCE_PACKAGE` edge it joins the source package's name, and with a purl `repository_id` it joins that repository. | Q39c, Q39d. |
| req-fedramp-20x-vdr-vex-2 | Current Statements On The Vulnerability | Implemented | A current statement scoped to the row's stream and assessing the row's vulnerability is in `vex`. One scoped to the stream but assessing another vulnerability is not, and neither is one that is `withdrawn`. | |
| req-fedramp-20x-vdr-vex-3 | Withdrawal Reverts | Implemented | A statement re-sent `withdrawn` is absent from the next read's `vex`, and the row and its exposure are otherwise unchanged. | |
| req-fedramp-20x-vdr-vex-4 | An Unjoined Row Says Why | Implemented | A row with no join has `vex` empty, `vex_stream` null and a `vex_unjoined_reason` of `not_a_package`, `no_host`, `no_operating_system`, `distro_version_unknown`, `distro_not_mapped`, `distro_ambiguous` or `source_ambiguous`. An unmapped operating system matches no statement. A host with two live operating systems that map to different tokens, or a mapped one beside an unmapped one, joins nothing (`distro_ambiguous`). Two that map to one token join it. A package with two source names joins nothing (`source_ambiguous`). A host whose live operating systems all have the version unknown joins nothing (`distro_version_unknown`); one beside a known release is `distro_ambiguous`. | Q39e; `distro_version_unknown` George, Q245 c (`::test_a_host_whose_release_is_unknown_says_so`). |
| req-fedramp-20x-vdr-vex-5 | Mark And Cite Only | Implemented | With a current `not_affected` statement on its row, an exposure keeps its key, evaluation and disposition. The disposition changes only when an approved `not-affected` exception cites the statement, through the existing table. | Q39a. |
| req-fedramp-20x-vdr-vex-6 | Fixed Is Cited Only | Implemented | A current `fixed` statement is cited with its advisory, and the exposure stays open while its finding is open. | Q39b option a. |
| req-fedramp-20x-vdr-vex-7 | The Report Cites The Vendor | Implemented | A record whose exposure has a current statement carries it in `supplementaryRiskInformation` as specified, screened, whatever its status. Its disposition, rating and document are the same as without the statement. | Q40. |
| req-fedramp-20x-vdr-vex-8 | Distro Table Is Documented And Open | Implemented | `DISTRO_TOKENS` holds the documented rows, each with its evidence in a comment, and nothing outside the table maps an operating system to a token. | |
| req-fedramp-20x-vdr-vex-10 | Binary Names Join The Source's Stream | Implemented | A `widget-tools` package with no `DERIVES_FROM_SOURCE_PACKAGE` edge, on an `amzn` `2023` host, whose row's vulnerability has a current `fixed` statement on stream `{rpm, amzn2023, core, widget}` with `binary_packages` naming it, joins that stream: `vex_stream` and `source_stream` are the `widget` stream, `source_route` is `fixed_statement_binaries`, and `vex` cites the `widget` stream's current statements on that vulnerability. The same statement for another vulnerability, a `withdrawn` one, an `affected` one, or one on another token names nothing. | George, Q197, 2026-12-17 ("the VEX join should read binary_packages"). |
| req-fedramp-20x-vdr-vex-9 | Read Only | Implemented | The join writes no node or edge and reads through `tap_grid.gryphon.read_scope` with the caller's `db_alias`. A tombstoned statement, edge or stream contributes nothing. | As `reach-12`. |

### PAIN Levels And Deadlines
----
RID: `req-fedramp-20x-vdr-pain`

Status: `Implemented`

FedRAMP publishes the PAIN vocabulary (N1 to N5) and the remediation matrix, and not the function from a finding to an N-level. This requirement ships everything about PAIN that a method does not decide: the ordered levels, the exposure column, and the deadline lookup. A method plugin supplies only the level (`stackarmor_vdr` is the first). Another evaluation system, with another way to reach an N-level, reuses all of this.

#### Implementation

**The pure module.** `tap_plugin/fedramp_20x_vdr/levels.py`, Django-free, defines the levels `N1` to `N5` in order, the exposure column from a likely-exploitable flag and an internet-reachable flag (`lev_irv` when both are true, `lev_nirv` when likely exploitable and not reachable, `nlev` when not likely exploitable), and the fail-safe `reduce_profiles` of `req-fedramp-20x-vdr-reach`.

**Reachability.** Internet reachable (IRV) is the exposure's reachability resolution (`req-fedramp-20x-vdr-reachability`), the same under every scheme: no record covering the exposure reads as true, and only a resolved `false` reads as false. Nothing here computes reachability.

**Backed factors.** A reader that must tell "nothing says" from "the value is true" needs the backed value, not the effective one. The plugin therefore exposes `tap_plugin.fedramp_20x_vdr.evaluations.backed_factors(exposure_ids, *, scheme, db_alias)`, `scheme` required (Q198), returning for each exposure `likely_exploitable` and `internet_reachable` (`true`, `false` or `None`, the analysis resolutions) and the backed `pain` (a level or `None`), where `None` means nothing backs a value (no covering record; no evaluation of that scheme, a null PAIN or an unbacked one, `req-fedramp-20x-vdr-method-3`). The effective value of `req-fedramp-20x-vdr-effective` is that value with `None` read as the worst case: `true` for the two flags, `N5` for `pain`.

**The deadline.** `tap_plugin/fedramp_20x_vdr/deadlines.py` exposes `deadline_hours(fedramp_class, pain, column, *, db_alias)`, which returns the `hours` of the `vdr_timeframe` row for the `VDR-TFR-PVR` rule, the class, the level and the column, and `None` for N1, for which FedRAMP publishes no timeframe (`req-fedramp-20x-vdr-low-pain`). The class defaults to `d` (`req-fedramp-20x-vdr-effective-3`). It returns hours, not dates: the clock anchor belongs to the deadlines requirement.

**The contract for a method.** A method computes, for each open exposure, its N-level, and writes it as its scheme's evaluation backed by `CITES_INPUT` edges and its declared defaults (`req-fedramp-20x-vdr-method`). It may also show its rows in its own Searches, calling `deadline_hours`. It was "stores nothing" until 2026-11-29 (George: the result is a standardized node every method shares).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-pain-1 | Pure Levels | Implemented | `levels.py` imports and runs with Django blocked, reads no node and gives the same output for the same input. | |
| req-fedramp-20x-vdr-pain-2 | Ordered Levels | Implemented | The levels N1 to N5 compare in order, and a value outside them is refused. | |
| req-fedramp-20x-vdr-pain-3 | Exposure Column | Implemented | The column is `lev_irv`, `lev_nirv` or `nlev` from the two flags, and a not-likely-exploitable finding is `nlev` whatever its reachability. A `likely_exploitable` with no covering exploitability record reads as true (`req-fedramp-20x-vdr-effective-1`, `-6`), so unknown never selects `nlev`. | The three columns of the timeframe table. |
| req-fedramp-20x-vdr-pain-4 | Reachability Is The Resolution | Implemented | IRV is true when no reachability record covers the exposure, and false only when its reachability resolution is `false`; the scheme does not change it. | `req-fedramp-20x-vdr-reachability`, `-effective-6`. Was read from one scheme's evaluation, default `max` (Q199, Q198). |
| req-fedramp-20x-vdr-pain-5 | Deadline From The Table | Implemented | `deadline_hours` returns the `vdr_timeframe` value for the class, level and column; for class D, N5 and `lev_irv` it is 12. | The 48 seeded `VDR-TFR-PVR` rows equal the memo's Appendix B (read 2026-10-20). |
| req-fedramp-20x-vdr-pain-6 | No Timeframe For N1 | Implemented | `deadline_hours` returns `None` for N1, and a method row shows a null deadline, not zero. | |
| req-fedramp-20x-vdr-pain-7 | Hours, Not Dates | Implemented | The function returns hours; no date arithmetic is done here. | The clock anchor is `req-fedramp-20x-vdr-deadlines`. |
| req-fedramp-20x-vdr-pain-9 | Backed Value Or None | Implemented | `backed_factors` returns a flag only from a covering analysis record and PAIN only when the scheme's method backs it (`-effective-6`, `-method-3`), by an evaluation made at or after the exposure's `opened_at`, and `None` otherwise; the effective value is `None` read as the worst case, so the two never disagree. | Lets a reader treat unknown as 'nothing says' while the base still fails safe. Was "a person or a method" (Q199 to Q202). |
| req-fedramp-20x-vdr-pain-8 | A Method Supplies Only The Level | Approved for Development | The plugin ships no scoring formula, weight or threshold; a `pain` on an evaluation comes from a method's result (`req-fedramp-20x-vdr-method`). | The method plugin owns its math. |

### Deadlines
----
RID: `req-fedramp-20x-vdr-deadlines`

Status: `Implemented`

Three clocks matter and each runs from a different instant. The evaluation deadline (VER-TFR-EVU) runs from detection: the provider should evaluate every vulnerability within 14, 7, 5 or 2 days for class A, B, C or D. The remediation deadline (VDR-TFR-PVR) is stated "from evaluation", and a vulnerability not fully mitigated or remediated within 192 days of evaluation is an accepted vulnerability (VER-TFR-MAV). The clock does not restart when PAIN is lowered (ruled 2026-10-16). The **exact** deadline of an evaluated finding therefore counts from `evaluated_at`, as the rules state, using the timeframe row for that finding's own effective factors; that computation is the partly evaluated Backlog item. The **v0 deadline** is a bound that is never later than the exact one: for every finding, evaluated or not, it counts from `first_detected_at` (the earliest possible anchor, because an evaluation cannot precede detection) and applies the worst-case row.

#### Implementation

Deadlines are shipped as one `module` Search runner, `vdr-deadlines` (`tap_plugin/fedramp_20x_vdr/searches/clocks.py`), whose `view` input selects one of the Searches below; the instance's Search nodes name the runner and set the view. It is computed on read, never stored. Detection time is `first_detected_at` on `compliance_finding` (available since `compliance_core` v0.8.4, Issue# 43 - compliance-core-tap). The runner does the date arithmetic itself, over every open exposure, joined to its evaluation under one scheme (`scheme`, required with no default, Q198) when it has one (Q200), reading each exposure's finding for `first_detected_at` (a source exposure's earliest-detected finding, `req-fedramp-20x-vdr-exposure-7`, whose `component` lists its binaries' names), with the class (`fedramp_class`, default `d`, reported as assumed) and the comparison instant (`now`, default the present) as inputs. Gryphon's temporal offset (Issue# 1064 - tap) was verified to work on 2026-10-21 but is not used: the backed factors the incident Searches need are already one function (`backed_factors`), and a runner keeps both Searches on one code path.

| Search | Meaning |
| --- | --- |
| evaluation overdue | Open exposures whose evaluation is not **complete** where `first_detected_at` plus the `VER-TFR-EVU` hours for the class is earlier than now. Complete needs all three (George, Q201e): `pain` method-backed under the scheme, a reachability record and an exploitability record covering the exposure (each resolution not `None`). A timestamp alone does not complete it. |
| remediation due | For every open exposure, evaluated or not: `first_detected_at` plus the `VDR-TFR-PVR` hours for the class at N5 and `lev_irv`, with the hours or days remaining. |
| remediation overdue | The same, restricted to those past the deadline. |
| acceptance reached | Open exposures where `first_detected_at` plus the `VER-TFR-MAV` hours is earlier than now. |
| evaluated | Evaluations with at least one factor set, each marked as showing the worst-case bound (`req-fedramp-20x-vdr-effective`). |
| detection time unobserved | Evaluations whose finding has a `null` `first_detected_at`. No deadline is computed for them and none is defaulted; they are listed. |

Every Search above uses the v0 bound defined in the paragraph before this table, never the exact deadline, and says so in its description. The exact deadline for an evaluated finding belongs to the partly evaluated Backlog item until Gryphon can do the per-finding lookup. An implementation that counts an evaluated finding from `evaluated_at` while still applying the worst-case row is not conformant: that pairing can be later than the exact deadline.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-deadlines-1 | Computed On Read | Implemented | No deadline, overdue flag or remaining-time value is stored on any node. | |
| req-fedramp-20x-vdr-deadlines-2 | Class D Worst Case | Implemented | For a finding detected at time t, the remediation deadline in v0 is t plus 12 hours. | The class D, N5, LEV and IRV cell. |
| req-fedramp-20x-vdr-deadlines-3 | Unobserved Detection Is Listed | Implemented | A finding with null `first_detected_at` appears in the "detection time unobserved" Search and in no overdue Search. | |
| req-fedramp-20x-vdr-deadlines-4 | Bound Stated, Anchor Is Detection | Implemented | Each remediation and acceptance Search counts from `first_detected_at` for every finding, evaluated or not, applies the worst-case row, and its description says it is a bound. | Anchoring an evaluated finding on `evaluated_at` with the worst-case row is non-conformant. |
| req-fedramp-20x-vdr-deadlines-6 | Complete Needs All Three | Implemented | An exposure is complete only when the scheme's method backs its `pain` and a reachability record and an exploitability record cover it. Missing any one, with `evaluated_at` set or not, it appears in the evaluation-overdue Search once past its evaluation deadline. | George, Q201e. Closes the timestamp-only bypass found in review. |
| req-fedramp-20x-vdr-deadlines-7 | One Finding | Implemented | The optional input `entity_id` limits `vdr-deadlines` and `vdr-incidents` to the evaluations of that finding's exposures, one row per exposure. | Lets a page follow one finding. |
| req-fedramp-20x-vdr-deadlines-8 | One Row Per Open Exposure | Implemented | Every deadline and incident Search returns one row per open exposure, left-joined to the scheme's evaluation, naming the finding, component, owner and container. An open exposure the scheme has not evaluated is a row with `evaluation_id` null, at the worst case: it is in `remediation_due` and in the internet-reachable incident Search. | George, Q200 ("yes to all"). Was "per open exposure evaluated under the scheme", which dropped an unevaluated exposure (fail-open). |
| req-fedramp-20x-vdr-deadlines-5 | Dependencies Landed | Implemented | `first_detected_at` exists on `compliance_finding` and the runner does the date arithmetic, so the Searches ship. | Issue# 43 - compliance-core-tap (v0.8.4). The runner is registered as `tap_plugin.fedramp_20x_vdr.searches.clocks:vdr-deadlines`. |
| req-fedramp-20x-vdr-deadlines-9 | Class In Either Case | Implemented | `fedramp_class` given as `A`, `B`, `C` or `D` is read as `a`, `b`, `c` or `d` wherever it is an input: the `vdr-deadlines`, `vdr-incidents` and `vdr-summary` Searches, `deadline_hours`, `evaluation_hours` and the `vdr_report` action's configuration. Rows and reports name it in lower case. Any other value is refused as before. The configuration schema's enum is widened to both cases; every configuration valid before stays valid and means the same, so `CONFIG_SCHEMA_VERSION` stays 1 and no migration step is owed. | George, Q209c, 2026-12-17. |

### Reportable Incidents
----
RID: `req-fedramp-20x-vdr-incidents`

Status: `Implemented`

FedRAMP lets a provider treat certain vulnerabilities as reportable incidents until they are partly mitigated. Under VER-TFR-IRI an internet-reachable, likely exploitable vulnerability with PAIN above N3 is one; under VER-TFR-NRI a likely exploitable vulnerability that is not internet-reachable at N5 is one. The first is stated as "SHOULD" for classes C and D and "MAY" for A and B; the second is "SHOULD" for class D and "MAY" otherwise. Under the worst case every finding in the cohort is a reportable incident at class D, and the Search shows that.

#### Implementation

Two Searches, the `view` values `internet_reachable` and `non_internet_reachable` of one `module` runner, `vdr-incidents` (`searches/clocks.py`), over **every** open exposure, joined to its evaluation under one named scheme when it has one (Q200), taking the same class input as the deadlines. Neither needs a timeframe row, so the partly evaluated case is computed exactly: a flag reads as unset unless an analysis record covers it, and PAIN unless the scheme's method backs it. The first returns exposures whose effective factors are likely exploitable (`likely_exploitable` null or true), internet-reachable (`internet_reachable` null or true) and PAIN above N3 (`pain` null or in N4, N5). The second returns exposures likely exploitable, with `internet_reachable` false, and effective PAIN N5 (`pain` null or N5). With nothing analyzed only the first returns rows; the second returns rows once a reachability record resolves `false`. Each Search states whether the class makes the rule a SHOULD or a MAY.

**Unbacked factors read as null.** The incident Searches count a factor as set only when its owner says so (`req-fedramp-20x-vdr-effective`, "A factor counts only when its owner says so"). An unbacked value therefore cannot take an exposure out of an incident Search; it stays in as if the factor were null, and an unbacked stored `pain` is listed in the row's `unsupported`. This guarantee is a ship condition, not a best effort: each incident Search is one runner that applies it (`req-fedramp-20x-vdr-incidents-6`). A PAIN the scheme's method backs places the exposure (`req-fedramp-20x-vdr-method-5`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-incidents-1 | Worst Case Is An Incident | Implemented | With the default class, every all-null evaluation appears in the internet-reachable incident Search. | |
| req-fedramp-20x-vdr-incidents-2 | Threshold Is Above N3 | Implemented | The internet-reachable Search requires effective PAIN greater than N3, and the other requires N5. | |
| req-fedramp-20x-vdr-incidents-3 | Modal Stated | Implemented | Each Search description says whether the rule is a SHOULD or a MAY for the class in use. | |
| req-fedramp-20x-vdr-incidents-4 | Partly Analyzed Is Computed | Implemented | An exposure is placed by its effective values: an exploitability resolution of `false` removes it from both Searches; a reachability resolution of `false` moves a likely exploitable N5 from the first Search into the second. | A method's backed PAIN places the exposure (`-method-5`). Was stated in terms of evidence on an evaluation (Q199 to Q202). |
| req-fedramp-20x-vdr-incidents-5 | Unbacked Reads As Worst Case | Implemented | An exposure with no covering analysis record stays in the first Search, and an unbacked `pain` reads as N5 and is listed in `unsupported`. | Verified by a test that writes the value without its backing. |
| req-fedramp-20x-vdr-incidents-6 | One Search Applies The Test | Implemented | Each incident Search is a single Search that applies the backing test itself, through `backed_factors`; no page has to show two Searches to get the right answer. | Whether Gryphon can express the test in one query was not established; the runner is the single Search instead (decided 2026-10-21 so the Searches are ready for the demo). A pair of Searches that depends on a page showing both is not conformant. |

### Summary Counts
----
RID: `req-fedramp-20x-vdr-summary`

Status: `Implemented`

A card or a chart needs counts and the deadline Searches return lists. `vdr-summary` (`searches/clocks.py`) counts them with the same code, so a count can never differ from the list it summarises. It stores nothing.

#### Implementation

Inputs: `view` (`counts`, the default, or `by_view`), `now`, `fedramp_class` (default `d`) and `scheme` (required, no default, Q198). `counts` returns one row: `exposures` (every open exposure, Q200), `evaluations` (those the scheme evaluated), `evaluation_overdue`, `remediation_overdue`, `acceptance_reached`, `evaluated`, `detection_unobserved`, `incidents_internet_reachable` and `incidents_non_internet_reachable`. `by_view` returns the same numbers as nine rows of `view`, `label` and `count`. Each count is the row total of the Search of that name.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-summary-1 | Counts Match The Lists | Implemented | Each count equals the number of rows the Search of that name returns for the same inputs. | |
| req-fedramp-20x-vdr-summary-2 | By View | Implemented | `by_view` returns the eight numbers as rows with `view`, `label` and an integer `count`. | |
| req-fedramp-20x-vdr-summary-3 | Zero Is Stated | Implemented | On a grid with no evaluations every count is 0, not missing. | |
| req-fedramp-20x-vdr-summary-4 | Bad Input Refused | Implemented | An unknown input, a `view` other than the two, a class other than a to d, and a run without `scheme` are refused with a `ValueError` naming the input. | Q198 adds the missing scheme. |
| req-fedramp-20x-vdr-summary-6 | Every Open Exposure Counted | Implemented | `counts` carries `exposures`, every open exposure, beside `evaluations`, those the scheme evaluated; an unevaluated open exposure raises `exposures` and not `evaluations`. | George, Q200. |
| req-fedramp-20x-vdr-summary-5 | Registered, Read Only | Implemented | The runner is registered as `tap_plugin.fedramp_20x_vdr.searches.clocks:vdr-summary` and writes nothing. | |

### Report Action
----
RID: `req-fedramp-20x-vdr-report-action`

Status: `Implemented`

FedRAMP asks a provider to send three VDR documents each period: the Vulnerability Detail Report, Accepted Vulnerability Info, and Historical VER Activity. This plugin builds them as a CARES action (`tap_cares/specs/spec-tap-cares-action.md` in core). An action is scheduled like a collector. It does work on the grid that is neither a collection nor an emission. One run builds the three documents for one offering and one scheme, validates them, and keeps each one as a file and a `vdr_report` node (ruled by George 2026-12-04, regscale r200 and r206).

Rejected: a panel form that writes when submitted (an export is a run with a record, not a page action); a collector (it collects nothing); a management command (no schedule can fire it, and it leaves no run record).

#### Implementation

`tap_plugin/fedramp_20x_vdr/actions/vdr_report/action.py` holds `VdrReportAction`. The grid read is `report/grid.py` (`exposure_facts`, `grid_histories`, `timeframes`). It is registered at `ready()` with `register_action("vdr_report", VdrReportAction, scope="fedramp_20x_vdr", name=..., description=...)`. The key must not be one a collector or emitter already holds (`req-tap-cares-action-node-4`).

| Declaration | Value |
| --- | --- |
| `ACTION_VERSION` | `1` |
| `CONFIG_SCHEMA`, `CONFIG_SCHEMA_VERSION`, `CONFIG_MIGRATIONS` | The configuration below, version `2`. Version 2 added `consolidate_host_groups` (`req-fedramp-20x-vdr-grouping`); the step from version 1 adds it as `[]`, and core applies it when a run or the editor reads a stored version 1 configuration (`req-tap-cares-runconfig-schema-migration`). |
| `SECRETS` | `NO_SECRETS`. The run reads the grid and calls nothing outside it. |
| `self_test` | The cut-down build below. |
| Overlap | The action does not overlap itself, so while one run of a configuration is in flight a second is refused (`req-tap-cares-runconfig-concurrency`). Two configurations for one offering are kept apart by the chain (`req-fedramp-20x-vdr-period`). |
| `DEADLINE` | 30 minutes, approved by George on atc2 Q28 ("go for 30 min"), from measured runs (ruled 2026-12-05, Q168e; the measuring grids per atc2 Q-r7c and Q-r7d). Synthetic grids, full run through the worker: 1,000 exposures 30.4 s, 5,000 exposures 178.3 s, 20,000 exposures 505.1 s; history reads about 80% of build time at each scale. |

**The configuration.** Every field is required and none has a default (`explicit-over-silent-defaults`). An operator makes it under `cares.configure`. The plugin seeds none.

| Field | Meaning |
| --- | --- |
| `fedramp_id` | The offering's FedRAMP ID (CDS-CSO-FID), pattern `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. It goes into each file's path and each report node, so it must be one safe path segment. The 2026-06-24 schemas have no field for it. |
| `certification_package_overview_uri` | `format: uri`. Written into every document, because the schemas require it. |
| `fedramp_class` | One of the classes the timeframe rows cover (`req-fedramp-20x-vdr-class-explicit`). |
| `scheme` | The evaluation scheme the documents report, such as `stackarmor` or `coalfire`, pattern `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` for the same reason. A run reads only that scheme's evaluations (`req-fedramp-20x-vdr-method-4`). A scheme name outside the pattern cannot be reported until this field widens. |
| `reporting_start` | `format: date-time`. Where this offering's first `vdt` and `avi` periods begin, and the start of every `mrh` document. |
| `consolidate_host_groups` | A list of `computing_core__host_group` keys, each `{"host_group_type", "stable_id"}`, without repeats: the groups whose duplicate records are written as one (`req-fedramp-20x-vdr-grouping`). `[]` consolidates nothing. Required like every other field; an absent list is refused, never read as empty. |

**One run**, in order:

1. Claim the chain nodes, read their versions, then read each kind's period start from the kept reports (`req-fedramp-20x-vdr-period`).
2. Read the exposures, their evaluations under `scheme`, and the findings, vulnerabilities and exceptions they reach, through `tap_grid.gryphon.read_scope`. Read the histories the documents need through `grid_histories` (below).
3. Build the three documents in memory (`req-fedramp-20x-vdr-mapping`).
4. Validate all three (`req-fedramp-20x-vdr-schemas`). If any one fails, the run fails, and nothing is stored or written.
5. Store each document through `ctx.files`.
6. Submit one batch through `ctx.submit_grift`. It holds the three run-minted `vdr_report` nodes, each with its `FILE_CONTENTS` edge, and the chain nodes, updated with the versions read in step 1.

A failure at step 6 leaves stored files with no report, a state core accepts (`req-tap-files-hold`). It does not move the chain, so the next run's periods start where the last kept report ended, and no gap appears.

**History reads go through one function.** `grid_histories(subjects, fields) -> dict[subject, versions]` is the only caller of core's history read, `tap_grid.history.timelines`, and makes one call for all the subjects it is given: one statement per history table, however many subjects. A run calls it for: the evaluations' `pain` (reductions); the exposures' `status` and the findings' `status` (when a record was remediated); and the covering exceptions' `status` and `expires_at` (when one came into or went out of force). Until 2026-12-28 it called the single-subject `timeline(subject, fields=...)` once for each subject; it now uses core's many-subject read (tap#1712). A call with no subjects returns nothing. A run may not read the grid from threads it starts itself (`req-tap-cares-collector-parallel` rule 14), so the run is single-threaded and the many-subject read is how it avoids one read per record. If any subject's history is not `complete`, the run fails and names every such subject. Reporting from a partial history would under-report reductions or drop a record that closed inside the period.

**What existed at the instant is listed, not read live.** A live read never returns a retired edge or node, so it cannot say what an exposure's findings were before one was deleted or moved. `grid_edges(edge_types, as_of, sources=, targets=)` is the plugin's only caller of core's as-of edge listing (`tap_grid.history.edges_as_of`, `req-grid-history-as-of`), and `_findings_at` of the node listing (`nodes_as_of`). One listing's statements do not grow with the number of edges. A run makes:

- two listings always, each as of `generated_at`: the `EXPOSES_COMPLIANCE_FINDING` edges of every exposure, and the `CONCERNS_COMPLIANCE_VULNERABILITY` edges of every finding;
- one node listing more when a finding those edges name was deleted since `generated_at`, and one more when a vulnerability they name was: each is held as it stood at `generated_at`, so a past-dated report still cites the finding and its CVE;
- for `req-fedramp-20x-vdr-supersession-9`, one listing for each distinct closing instant of a closed exposure whose finding was open at that closing and is not shown linked then by a link it still has. That is every exposure that reads `finding_unlinked`, and every exposure that closed with a linked open finding whose link was removed later. None when there is no such exposure;
- for `req-fedramp-20x-vdr-supersession-10`, nothing more when no finding has two holders and no exposure could have received a finding from a source exposure. Otherwise one spine read, for the batch that made each such edge, one history read more when such an edge has been retired since `generated_at` (its spine row then names the batch that retired it, so the batch that made it is read from its history and a same-run pair stays simultaneous in a past-dated report), and one listing for each batch that made a receiving edge, never one for each exposure.
- for `req-fedramp-20x-vdr-supersession-11`, nothing more when no finding has two holders and no exposure is superseded. Otherwise one read of the exposures' owner and container edges (`analysis.exposure_targets`), made once for the report however many pairs are compared.

**A report instant later than the clock is refused** (`InstantAfterClock`, raised by `refuse_future_instant` before anything is read): the error states the instant and the clock's value, and nothing is answered as of now instead. The clock is the application's (`django.utils.timezone.now()`), the one core's listings check against and the one `generated_at` is read from (`req-fedramp-20x-vdr-period`), so a run's own instant is never refused. An edge or node whose history is not `complete` fails the run, as above.

**A known gap.** For a finding deleted since a past report instant, the scanner name, the covering exceptions and the VEX statements come from live reads, and are blank in that past-dated report.

**The self-test** (ruled 2026-12-05, regscale Q169). It runs the same path on purpose, cut down: it checks that the configuration is sane and that the grid holds what the action expects. It builds all three documents for the would-be periods, each with at most one record, the first in key order of what the run would report, or zero records when the grid has none. It validates them against the pinned schemas and keeps nothing: it stores no file, writes no node and moves no chain. It fails, naming the cause, when:
- the configured class has no timeframe rows;
- no evaluation of the configured scheme exists and no method for that scheme is registered;
- a document does not validate;
- the history of a sampled subject is not `complete`.

**Who runs it.** Anyone holding `cares.run_actions`, by hand or from a schedule an operator holding `cares.manage_schedules` makes. There is no gate for this action alone in core's first version (owner ruling, tap#1204), so issuing a report needs no capability of this plugin's own.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-report-action-1 | Registered | Implemented | `vdr_report` is registered under scope `fedramp_20x_vdr` at `ready()`, reconciles to one `Action` node, and declares every item in the table above. | |
| req-fedramp-20x-vdr-report-action-2 | Every Setting Required | Implemented | A configuration missing any of the six fields, or with an empty text field, is refused by the configuration service, naming each missing field. | |
| req-fedramp-20x-vdr-report-action-3 | One Run, Three Reports | Implemented | A run on a grid with evaluations of the configured scheme closes `complete` with three stored files and three `vdr_report` nodes, one of each kind, each carrying the run's id as its `tap_run_id`. | |
| req-fedramp-20x-vdr-report-action-4 | Invalid Means Nothing Kept | Implemented | With one document made invalid, the run fails naming the schema `$id` and the JSON pointer, and no file or report node is written; the chain claim, which holds no period, is the only write. | |
| req-fedramp-20x-vdr-report-action-5 | Incomplete History Fails | Implemented | With one evaluation's history incomplete, the run fails naming that evaluation, and nothing is kept. | |
| req-fedramp-20x-vdr-report-action-6 | History Behind One Function | Implemented | `grid_histories` is the plugin's only caller of core's history read (`timelines`), a run calls it once per subject kind with every subject the documents report, and the number of statements one call makes does not grow with the number of subjects. The edges and findings that existed at `generated_at` and are retired now are read through `grid_edges` and `_findings_at`, the plugin's only callers of core's as-of listings. | Many-subject read since 2026-12-28. As-of listings since Q456 and Q457. |
| req-fedramp-20x-vdr-report-action-7 | Self-Test Is Cut Down | Implemented | On a grid with many evaluations, a self-test builds three valid documents of at most one record each, and leaves the file store, the grid and the chain unchanged. On a grid with no evaluations of the scheme, each document has zero records and validates. | Ruled 2026-12-05, Q169. |
| req-fedramp-20x-vdr-report-action-8 | Self-Test Names The Mismatch | Implemented | A configuration whose class has no timeframe rows, or whose scheme has neither evaluations nor a registered method, fails the self-test with that cause named. | |
| req-fedramp-20x-vdr-report-action-9 | Deadline Measured | Implemented | The declared `DEADLINE` is the one George approved from a recorded measured run, and the run's duration and history-read share are recorded with it. | Ruled 2026-12-05, Q168e. Measured on synthetic grids (atc2 Q-r7d option c), approved as 30 minutes on atc2 Q28. |

### Report Documents
----
RID: `req-fedramp-20x-vdr-report`

Status: `In Development`

Each kept document is one `vdr_report` node and one file in core's file store (`specs/spec-tap-file-store.md`). The node is the file's format record (`req-tap-files-format-record`): it records what the bytes are, for which offering, scheme and period, and against which schema. There are three kinds, the FedRAMP schemas of 2026-06-24: the Vulnerability Detail Report (`vdt`, VER-RPT-VDT and VER-RPT-PER), Accepted Vulnerability Info (`avi`, VER-RPT-AVI) and Historical VER Activity (`mrh`, VER-TFR-MRH).

Rejected: the JSON body in a field of the node (a whole document belongs in the store core keeps for documents, which gives the digest, the download route and kept versions); one node holding three bodies (a format record describes one file).

#### Implementation

Entity type `fedramp_20x_vdr__vdr_report`, class `Fedramp20xVdrReport` (not `VdrReport`: core names the reverse accessor on `Entity` after the class, Gryphon joins on it, and fedramp_20x_ksi already has a `VdrReport`), run-minted: it inherits core's `RunMinted` mixin (`tap_cares.runs`), which supplies `tap_run_id`, a non-null indexed UUID column, and adds it to the type's schema and required lists (`req-tap-cares-run-id`). The plugin declares no run field of its own. The action leaves `tap_run_id` out of the node it submits: core fills it with the submitting run's id and refuses a node that names any other value (`req-tap-cares-action-context`). `NATURAL_KEY = ("tap_run_id", "kind")`. Default dimensions `{"fedramp.rule": "vdr"}`.

| Field | Meaning |
| --- | --- |
| `tap_run_id`, `kind` | The `ActionJob` that made it (core's stamp, never written by the plugin), and `vdt`, `avi` or `mrh`. |
| `generated_at` | The database time at which the run read the chain after its claim (`req-fedramp-20x-vdr-period`), shared by the run's three documents. Not `task_started_at`: a run that started earlier but claimed later must not end its period before a report kept in between. |
| `period_from`, `period_to` | For `vdt` and `avi`, the document's `reportPeriod`. For `mrh`, from `reporting_start` to `generated_at`. `period_to` always equals `generated_at`. |
| `schema_id`, `schema_version` | The document schema's `$id` and `$schemaVersion`. |
| `fedramp_id`, `certification_package_overview_uri`, `fedramp_class`, `scheme`, `reporting_start` | Copied from the configuration revision the run pinned. A report states what it was generated with, and the configuration can change later. |
| `run_configuration_id`, `run_configuration_version` | The configuration and the revision the run pinned. |
| `record_count` | The number of records in the document; `0` is valid (`req-fedramp-20x-vdr-period-4`). |

**The body.** Each document is a new file, held through `ctx.files.hold` at `/fedramp_20x_vdr/<fedramp_id>/<scheme>/<kind>/<fedramp_id>-<kind>-<generated_at as YYYYMMDDTHHMMSSZ>-<run_id>.json`, with media type `application/json`. The `run_id` makes the path unique to the run, so two runs that start in the same second, and race for one period, never name the same file. It is a new file every time, never a new version of an old one (`req-tap-files-hold`). `FILE_CONTENTS` runs from the `tap_file` to the `vdr_report`, carrying the file's `sha256`. The manifest declares `[file_store] required = true`.

**Kept (CDS-CSO-HAD; FRR-ADS-09, three years).** The file store deletes nothing (`req-tap-files-immutable`). This plugin never deletes a report node or its file, and relies on core never sweeping run-minted nodes. If core ever proposes a retention sweep, it must exempt these nodes, or be ruled on with this requirement in view (accepted residual, regscale r203).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-report-1 | One Node, One File | Implemented | Each kept document has one `vdr_report` node joined to its file by `FILE_CONTENTS`, whose `sha256` equals the file's. | |
| req-fedramp-20x-vdr-report-2 | States What Made It | Implemented | Every report node carries the configuration revision's offering facts, class, scheme and `reporting_start`, and editing the configuration afterwards changes no existing report. | |
| req-fedramp-20x-vdr-report-3 | FedRAMP ID Carried | Implemented | Every file name and every report node carry the configured `fedramp_id`. | |
| req-fedramp-20x-vdr-report-5 | Paths Are Safe And Unique | Implemented | A configuration whose `fedramp_id` or `scheme` holds `/` or `\`, starts with `.`, or is longer than 64 characters is refused; an inner `..`, with no separator, stays one segment and is allowed. Two runs started in the same second write different paths, and the winner's bytes keep their digest. | Review round 1 on PR #60. |
| req-fedramp-20x-vdr-report-4 | Kept | Implemented | No code path in the plugin deletes a `vdr_report` or its file. | |
| req-fedramp-20x-vdr-report-6 | Installs Beside KSI | Implemented | The model's reverse accessor on `Entity` is its class name lowercased and is not `vdrreport`, the name fedramp_20x_ksi's `VdrReport` takes; Django's system check reports no clash on it. | coalfire-method, 2026-12-11: the playground demo record installs both plugins. |

### Pinned Schemas
----
RID: `req-fedramp-20x-vdr-schemas`

Status: `In Development`

A document is checked against FedRAMP's own schema before anything is kept, from copies the plugin ships, never over the network.

#### Implementation

The four FedRAMP files are vendored byte for byte in `tap_plugin/fedramp_20x_vdr/data/fedramp/`: the three document schemas and the common definitions they reference, at `$schemaVersion` 0.1.1 and 0.4.2, fetched 2026-12-05 from `https://www.fedramp.gov/schemas/` (the bare `fedramp.gov` `$id` URLs answer 301 there). Their source URLs and SHA-256 digests are recorded in `data/fedramp/SOURCES.json` and pinned by a test. Code: `tap_plugin/fedramp_20x_vdr/report/schemas.py`, whose `checked` is the one gate a run passes before keeping anything; tests: `tests/test_report_core.py::TestSchemas`. Criterion 1's second half, every report recording the identity, lands with the report node. Validation uses JSON Schema 2020-12, with every `$ref` resolved from the vendored copies by `$id`. `format` is actually checked for `date-time` and `uri`, using checkers this plugin registers from the standard library, because jsonschema's own `date-time` check depends on an optional package and passes everything without it. An invalid document is reported with every error's JSON pointer. A new FedRAMP schema release is a data change: new vendored files and a new `schema_id`. No new dependency: `jsonschema` and `referencing` are already in core.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-schemas-1 | Pinned | In Development | The vendored files match their recorded digests, and every report records the `$id` and `$schemaVersion` it was validated against. | |
| req-fedramp-20x-vdr-schemas-2 | Offline | Implemented | Validation succeeds with the network unavailable. | |
| req-fedramp-20x-vdr-schemas-3 | Formats Checked | Implemented | A document whose `detectedAt` is not an RFC 3339 date-time, or whose `certificationPackageOverviewUri` is not a URI, fails validation. | Proves the checkers are active. |

### Document Field Mapping
----
RID: `req-fedramp-20x-vdr-mapping`

Status: `Proposed`

How each schema field is filled from facts on the grid. It absorbs the former Backlog row Accepted Vulnerability Record (VER-RPT-AVI). The rule throughout: a field is written only from an observed value. An optional field with no value is omitted, and nothing is invented. FedRAMP's guidance points the same way: leave an inapplicable rating unset where the schema allows, and schema validity alone does not make a report complete (vdr-migration FAQ 34 and 38, read 2026-11-24).

Rejected: reporting an unknown LEV, IRV or PAIN as the worst case (the worst case is how deadlines are computed, not a statement that someone evaluated the vulnerability); leaving out exposures with missing facts (that hides a vulnerability).

#### Implementation

**Records.** One record per `vdr_exposure`, matching the plugin's unit (ruled by George 2026-11-29): every exposure open at `generated_at`, every one closed inside the period, and, for `mrh`, every one that existed since `reporting_start`. A superseded exposure (`req-fedramp-20x-vdr-supersession`) is no record: its finding is reported under the exposure that replaced it. Neither is a closed exposure whose finding is gone (`req-fedramp-20x-vdr-supersession-9`). An exposure is reported whether or not the configured `scheme` has evaluated it. Its evaluation under that scheme, when one exists, supplies the factors; when none exists, every factor is unknown, the fields that carry them are omitted, the supplementary text says "Not evaluated under scheme `<scheme>`", and its overdue status is computed from the worst case like any unknown value (`req-fedramp-20x-vdr-effective`). A detected vulnerability never drops out of a report because a method has not reached it. A finding running in two containers gives two records. A source exposure (`req-fedramp-20x-vdr-exposure-7`) is one record for all its findings: open while any is open, detected at the earliest `first_detected_at`, its vulnerabilities and scanners the union of theirs, and covered by an exception only when the exception covers every one of its findings still open. It is `withdrawn` only when the finding that left open last went straight to `withdrawn`, and its `closed_at` is the latest of the exposure's closing and its findings' resolutions. A finding whose `EXPOSES_COMPLIANCE_FINDING` edge was made after `generated_at` (it joined later) is not part of the record at that instant (`-mapping-15`). Its binaries are not written (VER-RPT-NID, below).

**`providerTrackingId`.** `vdr-exposure:` followed by the SHA-256 hex digest of the exposure's natural key as canonical JSON (sorted keys, no spaces). It is the same identifier the `regscale` emitter sends as `external_id` (`req-regscale-payload-2`). So a record keeps one identity across runs, reloads, grids and both channels, and no path, host or repository name leaves in it.

**Disposition**, first match wins. An exception is in force for a finding when compliance_core's own `finding-exception-coverage` runner (`req-compliance-core-exception-coverage`, its eight conditions) reports the finding covered by it at `generated_at`. The report calls the runner rather than re-deriving coverage, so a finding the stackarmor rows call covered and the report calls covered always agree (atc2's call on hard-things' Q-a, 2026-12-11). The runner reads open findings only, so a resolved finding is `remediated`. `report/grid.py` `covering_exceptions` pages it the way stackarmor's rulings do, asking for each finding past a full page by itself.

**An exception settles a whole finding.** Coverage is per finding: the scope an exception records below the finding (one package of several) is not read here, and reading it is on compliance_core's backlog. One finding can name several binaries, each with its own exposure, and an exception in force for the finding changes the disposition of every one of them. So do not record a whole-finding `not-affected` or `false-positive` exception when one of the finding's binaries is affected: the affected binary's exposure would read `false-positive` with the rest. Leave the finding without the exception, or record one only when every binary it names is covered by the claim (George's decision, relayed by atc2 as Q275 and Q276, 2026-12-18; Issue# 132 - fedramp-20x-vdr-tap, closed as not planned).

| # | Disposition | When |
| --- | --- | --- |
| 0 | `superseded` | The exposure is `closed` at `generated_at` and was replaced, not remediated: it has a `SUPERSEDED_BY_EXPOSURE` edge to an exposure this report holds, or, with no edge, history shows its finding open under another open exposure at its closing (`req-fedramp-20x-vdr-supersession`). Before every other row, an exception in force included. It takes the time of its latest closing. A `superseded` record is left out of all three documents, and the run summary counts the records left out (George, Q263a). |
| 1 | `false-positive` | An exception in force of kind `false-positive`, or `not-affected` with any justification except `inline-mitigations-already-exist`. |
| 2 | `withdrawn` | Its finding is `withdrawn` (compliance_core: the scanner stopped observing it, with no fix) at `generated_at`, its last departure from `open` went straight to `withdrawn` (not `resolved` first), and that was no later than the exposure closed. Not remediated (Q52 option a). It takes the time of that departure, and the finding's `withdrawal_reason` at `generated_at`. A `withdrawn` record is left out of all three documents, so the reports show the environment as it is now (George, Q55b option F3); the run summary counts the records left out, by reason (`req-fedramp-20x-vdr-mapping-16`). |
| 2a | `finding-gone` | The exposure is `closed` at `generated_at` and its finding is gone with no fix: every finding it had was deleted (`finding_deleted`), or a finding of it was still `open` at its latest closing and concerned no vulnerability at that closing (`finding_unlinked`) (`req-fedramp-20x-vdr-supersession-9`). Not remediated (George, Q456). It takes the time of its latest closing. The record is left out of all three documents, as a `withdrawn` one is; the run summary counts the records left out, by reason (`req-fedramp-20x-vdr-mapping-19`). |
| 3 | `remediated` | The exposure is `closed`, or its finding is `resolved`, and rows 0, 2 and 2a do not apply. |
| 4 | `fully-mitigated` | An exception in force of kind `not-affected` with `inline-mitigations-already-exist`. A `mitigated` exception is `partially-mitigated` (row 6) whatever the PAIN: the "or `mitigated` with a backed rating of N0" clause is dropped (George, Q200), since no writer produces N0; it returns with `req-fedramp-20x-vdr-pain-mitigation`. |
| 5 | `accepted` | An exception in force of kind `accepted-risk` or `operational-requirement`. Or the exposure is open and its anchor plus the `VER-TFR-MAV` row's hours (192 days) is not after `generated_at`; rows 1 to 4 have already taken every record that is a false positive, withdrawn, without its finding, remediated or fully mitigated, so "not fully mitigated" is the table order itself. |
| 6 | `partially-mitigated` | Any other exception in force of kind `mitigated`. compliance_core does not say whether a mitigation is full, so the smaller claim is made. |
| 7 | `active` | Otherwise. |

The **anchor** is `evaluationCompletedAt`, else `detectedAt`: the earlier bound, as in `req-fedramp-20x-vdr-deadlines`. For an exposure that replaced others, `evaluationCompletedAt` is the earliest in its chain, and for one whose finding another exposure held before it, the earliest of those too (below); in both cases only among exposures on its own runner (`req-fedramp-20x-vdr-supersession-11`). The anchor can therefore be earlier than the exposure's own evaluation, and the exposure overdue at the moment it is evaluated (`req-fedramp-20x-vdr-supersession-10`).

**Which document.** A `superseded` record goes to none (row 0). A `withdrawn` record goes to none (row 2). A `finding-gone` record goes to none (row 2a). An `accepted` record goes to Accepted Vulnerability Info and to the historical document's `acceptedVulnerabilities`. Every other record goes to the Vulnerability Detail Report and to `activeVulnerabilities`. An accepted vulnerability whose exception lapses returns to the detail report (vdr-migration FAQ 37). A `vdt` or `avi` lists:
- every exposure that is currently `active`, `accepted` or mitigated;
- every exposure whose disposition became `false-positive` or `remediated` inside the period.

**When a disposition changed** comes from `grid_histories`, never from current state alone. `remediated` takes the time of the latest transition into its current state: the last version in which the exposure's `status` became `closed` or its finding's `status` became `resolved`. An exposure closed, reopened (`req-fedramp-20x-vdr-exposure-collector-4`) and closed again is reported in the period of its last closing. `false-positive` likewise takes the time of the latest version in which a covering exception of that kind came into force. A transition with that time after `period_from` and at or before `period_to` puts the record in the period. A record already `remediated` or `false-positive` before `period_from` is left out of the period documents and stays in `mrh`.

The `mrh` document lists every exposure evaluated under the scheme since `reporting_start`, at its latest disposition.

**`vulnerabilityDetail`.**

| Field | Source |
| --- | --- |
| `detection.detectedAt` | The finding's `first_detected_at`; when that is null, the finding entity's creation time, and the supplementary text says the source gave no detection time. |
| `detection.detectionSource` | The `name` of the `compliance_scanner` that `DETECTS_COMPLIANCE_FINDING` the finding, or that `PERFORMS_COMPLIANCE_SCAN_RUN` the run that `REPORTS_COMPLIANCE_FINDING` it; else the finding's `source`. |
| `vulnerabilityDescription` | Each linked `compliance_vulnerability`'s `vuln_id` and `title`; for a finding with none, the finding's `name`. |
| `evaluationCompletedAt` | Set when the evaluation is complete (George, Q201e): `pain` method-backed under the scheme, and a reachability record and an exploitability record covering the exposure. It is the latest of the evaluation's `evaluated_at` and the deciding records' `analyzed_at`; omitted otherwise. For an exposure that replaced others it is the earliest such time among itself and the exposures it replaced, once its own evaluation is complete (`req-fedramp-20x-vdr-supersession`, Q264b). The exposures that held one of its findings before it count the same way, for the time only (`req-fedramp-20x-vdr-supersession-10`, Q457). |
| `isInternetReachable`, `isLikelyExploitable` | The reachability and exploitability resolutions (`req-fedramp-20x-vdr-reachability`, `-exploitability`), the same under every scheme; omitted when no record covers the exposure. |
| `currentRating` | The backed `pain`; omitted when null and for `false-positive`. |
| `potentialAgencyImpact` | When rated, the rating and the scheme that produced it; omitted when unrated. |
| `painReductionEvents` | From `grid_histories`: each version whose `pain` is lower than the previous non-null `pain`, with `reducedAt` its version time and `rating` its `pain`. `[]` when the exposure was rated and never reduced; omitted when it was never rated. The reduction events of the exposures it replaced are added, in time order (Q264d). |
| `overdueStatus` | Below; omitted for `false-positive` and `remediated`. |
| `supplementaryRiskInformation` | Composed only from this allowlist: CVE ids and aliases; the CISA KEV listing date and due date when `kev` is true; the EPSS score and date; and each absence that applies (not evaluated under the scheme or not rated, likely exploitability not analyzed, internet reachability not analyzed, detection time not given). The schemas have no KEV or CVE field, so they are carried here. For an exposure that replaced others: "Replaces" and the `providerTrackingId` of each (Q264a); the schema has no field for a predecessor. |
| `finalDisposition` | `False Positive`, `Remediated`, `Fully Mitigated` or `Partially Mitigated` from the disposition; omitted for `active` and `accepted`. |
| `projectedNextReduction` | Omitted: nothing records a planned mitigation (`req-fedramp-20x-vdr-next-reduction`, Backlog). |

**`acceptedVulnerabilityInfo`.** `vulnerabilityDetail` as above. `acceptanceRationale` is the exception's kind and `description`, which by compliance_core's convention is the business rationale. An empty description gives "`<kind>` exception recorded with no rationale", and the run report warns naming the exception. Acceptance by the 192-day rule gives "Not fully mitigated or remediated within 192 days of `<evaluation | detection>` (VER-TFR-MAV)".

**`overdueStatus`**, first match, with the configured class:

1. `kev` is true and `kev_due_date` is before `generated_at`: overdue, "Past the CISA KEV due date `<date>` (VDR-TFR-KEV)".
2. The rating is not complete, and `detectedAt` plus the class's `VER-TFR-EVU` hours is before `generated_at`: overdue, "Not evaluated within `<n>` days of detection (VER-TFR-EVU, class `<x>`)".
3. The anchor plus `deadline_hours(class, pain, column(lev, irv))` is before `generated_at`, with unknown values read as N5 and true (`req-fedramp-20x-vdr-effective`): overdue. The explanation names the hours, the table cell, the anchor, and which inputs were read as the worst case.
4. Otherwise not overdue, with "Due `<date>`", or "No FedRAMP timeframe for `<N>`" when `deadline_hours` returns `None`.

This is the exact deadline for a rated exposure, computed in Python from `deadline_hours`. The shipped `vdr-deadlines` Search keeps its worst-case bound, and `req-fedramp-20x-vdr-partial` (Backlog) still concerns that Search.

**Nothing exploit-enabling (VER-RPT-NID).** Every text field is composed only from the sources named above. Never written:
- a finding's `description` or `summary`, or its `source_key`;
- any component, host, container, program, path, URL or port;
- a CVSS vector;
- any free text a method returns.

Every text the documents carry passes one screen before it is written: each field above, whatever its source (scanner `name`, vulnerability `title`, finding `source` and `name`, exception `description`, and every composed explanation). Two of them come from the provider rather than from a published source: the `name` of a finding with no vulnerability, and an exception's `description`. A match is never written either way. A URL, an IP address, a `host:port`, a file-system path or an email address is cut out, together with the whole whitespace-delimited token it sits in (so a path or `host:port` never leaves a remnant), and the document shows `[removed: <pattern>]` in its place. Each cut is recorded as a warning (`SCREENED_TEXT_REMOVED`) in TAP's run report, naming the exposure, the field and the pattern and keeping the removed text verbatim, so it can be reviewed later; it is never written into a FedRAMP document or file. The run does not fail on a match. George chose option b of atc2 Q19 ("we don't want to fail the run. the report generated by the run should document what was removed and why so we can review it later") and answered atc2 Q21 "a i , b verbatim, c marker" (the record goes in TAP's run report, not the FedRAMP documents; it keeps the removed text verbatim; the document shows a marker where text was cut), source handoffs/2026-12-10-stackarmor-vdr/RULING.md. The self-test applies the same screen and counts the cuts in its summary. A built document is screened once more before it is kept (`screen_document`): a text that reaches that gate unscrubbed was changed after the builder, and that fails the run, naming the field and the pattern, never the text. The screen catches the common exploit-enabling shapes; it cannot judge prose, so the report page still says these two texts are the provider's.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-mapping-1 | One Record Per Exposure | Proposed | One finding in two containers gives two records with different `providerTrackingId`s; an evaluation of another scheme adds no record and supplies no factor. | |
| req-fedramp-20x-vdr-mapping-14 | Unevaluated Still Reported | Proposed | With no evaluation under the configured scheme: an open exposure appears in the detail report with no rating or factor fields, "Not evaluated under scheme" in its supplementary text, and an overdue status computed from the worst case; one closed inside the period appears there as `remediated`; and both appear in `mrh`. | Review round 4 on PR #60, Q170. |
| req-fedramp-20x-vdr-mapping-2 | Same Id As The Emitter | Proposed | An exposure's `providerTrackingId` equals the `external_id` `regscale` sends for it, and stays the same across runs and a change to its title or status. | |
| req-fedramp-20x-vdr-mapping-3 | Required Fields Always Filled | Proposed | Every record has `providerTrackingId`, `detectedAt`, `detectionSource` and `vulnerabilityDescription`, including one whose finding has no `first_detected_at` and no vulnerability. | |
| req-fedramp-20x-vdr-mapping-4 | Unknown Is Omitted | Proposed | An unrated exposure has no `currentRating`. With no exploitability record covering it, there is no `isLikelyExploitable`. The supplementary text names each absence ("Likely exploitability not analyzed", "Internet reachability not analyzed"). | |
| req-fedramp-20x-vdr-mapping-5 | Disposition Precedence | Proposed | A table test covers each row of the disposition table and each pair of overlapping conditions; a fully mitigated open exposure past 192 days is `fully-mitigated` in the detail report, and a partially mitigated one is `accepted`. A `mitigated` exception with a backed N0 is `partially-mitigated`. | Order fixed in review round 3 on PR #60. The N0 case dropped (Q200). |
| req-fedramp-20x-vdr-mapping-6 | Accepted Two Ways | Proposed | An `accepted-risk` exception in force puts the record in Accepted Vulnerability Info, with the exception's description as rationale. An open exposure 192 days past its anchor goes there with the VER-TFR-MAV rationale. An expired exception returns the record to the detail report. | Absorbs the former Backlog row Accepted Vulnerability Record (VER-RPT-AVI). |
| req-fedramp-20x-vdr-mapping-7 | False Positives Reported, Not Rated | Proposed | A false positive appears in the detail report with `finalDisposition` `False Positive`, and no `currentRating` or `overdueStatus`. | |
| req-fedramp-20x-vdr-mapping-8 | Overdue Explained | Proposed | Each of the three overdue causes yields `isOverdue` true with its explanation, under the configured class. | |
| req-fedramp-20x-vdr-mapping-9 | Reductions From History | Proposed | PAIN versions N5, N3, N3, N2 give two reduction events. An exposure never rated has no `painReductionEvents`; one rated and never reduced has `[]`. | |
| req-fedramp-20x-vdr-mapping-12 | Closed Inside The Period | Proposed | An exposure closed halfway through a period appears in that period's `vdt` as `remediated`, and not in the next period's; one closed before the period appears in neither, and in `mrh`. | Review round 2 on PR #60. |
| req-fedramp-20x-vdr-mapping-13 | Reclosed Reported Again | Proposed | An exposure closed in period 1, reopened, and closed again in period 2 appears as `remediated` in both periods' `vdt`, each at its own closing. | Review round 3 on PR #60. |
| req-fedramp-20x-vdr-mapping-10 | Nothing Exploit-Enabling | Proposed | A finding whose description, `source_key` and component name each contain a marker string yields three documents in which no marker appears. | |
| req-fedramp-20x-vdr-mapping-11 | Every Text Screened | Implemented | A URL, IP address, path or `host:port` placed in turn in a finding's `name`, an exception's `description`, a scanner's `name`, a vulnerability's `title` and a finding's `source` is cut from the document and replaced by `[removed: <pattern>]`; the run completes and its report holds one `SCREENED_TEXT_REMOVED` warning naming the exposure, the field and the pattern with the removed text verbatim; no stored file holds that text. A text changed after the builder fails the final gate. | Review rounds 1 and 2 on PR #60 (fail). Remove, mark and record: George chose option b of atc2 Q19 ("we don't want to fail the run. the report generated by the run should document what was removed and why so we can review it later"); Q21 a(i), b, c. |
| req-fedramp-20x-vdr-mapping-15 | One Instant | Implemented | Every history the documents read is cut at `generated_at`, and exposure and finding status are read from it: an exposure open at `generated_at` that closes before the history read is reported open in that run and closed in the next run's period, and an exposure recorded only after `generated_at` is not in the run's report. The reachability and exploitability resolutions and the backed PAIN are read as of `generated_at` too: a record, evaluation or edge created or written after it, or a record analyzed after it, is not read and reads as the worst case, so a later write never makes an earlier report better (found in review of fedramp-20x-vdr-tap#112). An exposure's findings and a finding's vulnerabilities are the ones it had at `generated_at`: an edge or finding retired since is still read, and one made since is not. A `generated_at` later than the clock is refused, with both values in the error. | Issue# 84 - fedramp-20x-vdr-tap. Retired edges and findings since Q456. |
| req-fedramp-20x-vdr-mapping-16 | Withdrawn Is Not Remediated | Implemented | A finding compliance_core marks `withdrawn` before its exposure closed gives the disposition `withdrawn`, never `remediated`, whether or not the exposure collector has closed the exposure yet. An exposure that closed before its finding was withdrawn, or whose finding was `resolved` before it was `withdrawn`, stays `remediated`. A `withdrawn` record appears in no document and no record count; a run with one completes, and its summary names the count by `withdrawal_reason`, any value accepted. | Q52 option a and Q55b option F3 (George, 2026-12-11). compliance_core v0.9.6 first carries the status and reason. |
| req-fedramp-20x-vdr-mapping-18 | Superseded Is Not Remediated | Implemented | A superseded exposure appears in no document and no record count, whatever else is true of it (an exception in force, a withdrawn finding); every document still validates; the run completes and its summary names the count. | Q263a (George, 2026-12-18). Issue# 128 - fedramp-20x-vdr-tap. |
| req-fedramp-20x-vdr-mapping-19 | A Gone Finding Is Not Remediated | Implemented | A closed exposure whose finding is gone appears in no document and no record count, and never as `Remediated`; every document still validates; the run completes, and its summary names the count by reason (`finding_deleted`, `finding_unlinked`). `superseded`, a `false-positive` exception and `withdrawn` come first. | Q456 (George, 2026-12-30). Issue# 130 - fedramp-20x-vdr-tap. |
| req-fedramp-20x-vdr-mapping-17 | Completed When All Three Are | Implemented | `evaluationCompletedAt` is set only when the scheme's method backs `pain` and a reachability and an exploitability record cover the exposure, and it is the latest of the evaluation's `evaluated_at` and the deciding records' `analyzed_at`; missing any one, it is absent. | George, Q201e. |

### Period Chain
----
RID: `req-fedramp-20x-vdr-period`

Status: `Implemented`

VER-RPT-PER asks that each report cover everything since the last one. The chain belongs to the offering, not to a configuration. It is kept per FedRAMP ID, scheme and kind, so replacing a configuration neither restarts nor forks it (ruled by George 2026-12-05, Q168a and Q168b).

Rejected: `ctx.previous_run()`, which sees only one configuration's own runs, so a replacement configuration would restart the chain at its own `reporting_start` (a gap or an overlap the PMO sees); refusing a run while another configuration names the same offering (it forbids a safe setup instead of guarding it).

#### Implementation

Entity type `fedramp_20x_vdr__vdr_report_chain`, persistent, one per `(fedramp_id, scheme, kind)` for `vdt` and `avi`. `NATURAL_KEY = ("fedramp_id", "scheme", "kind")`. `HEADS_VDR_REPORT` runs from it to the last report that advanced it. It is a guard and nothing else: `last_claim_run_id` names the run that last claimed it and `last_advance_run_id` the run that last advanced it, and no period is ever read from it. Which report is the head is the `HEADS_VDR_REPORT` edge, which only the guarded advance writes.

- **Start comes from the kept reports.** A run's `vdt` or `avi` period starts at the `period_to` of the latest kept `vdr_report` of that FedRAMP ID, scheme and kind, whichever configuration kept it. When none exists, it starts at the configuration's `reporting_start`. It ends at `generated_at`, the application's clock (`django.utils.timezone.now()`) read after the claim by `_report_instant`, the one place a run reads its instant. The grid's history is stamped with that clock and core's as-of listings are checked against it, so the history, the as-of reads and the periods share one clock. Any report kept before that read ended at or before its own read, so a start never follows its end. This assumes the application hosts' clocks agree. Where they do not, a run on a host whose clock is behind can read an instant earlier than the end of a report another host kept: its period would not run forward, and the run is refused, keeping nothing. A period is never kept inverted, and the run does not wait, retry or move its instant. Neither a missing nor a reset chain node can move a start.
- **Claim, then read.** A run first writes the chain node with `last_claim_run_id` set to its own run id, in its own batch. Because every claim writes a value no other run writes, every claim changes the node and bumps its version, whatever the grid does with a write that changes nothing. The claim touches no edge, so a run that claims and then fails leaves the head where it was. The grid has no create-only write (a create-only import mode is Issue# 1394 - tap), so this write may land on an existing node and bump its version. That is harmless, because the node holds no period: it only makes every run that read the node earlier hold a stale version. After the claim, the run reads the node's version and then the kept reports, in that order, so its start reflects every report kept before its claim.
- **Guarded advance.** The report batch writes `last_advance_run_id` (this run's id) on each chain node and moves its `HEADS_VDR_REPORT` edge to this run's report, with `entity_expected_version` on the node set to the version read after the claim (`req-tap-cares-action-writes-5`). Because the advance also writes a value no other run writes, a committed advance always bumps the version. So of any runs that read the same version, at most one advance commits, and the rest fail on the version check, whatever order the claims and reads fell in. If any other run claimed or advanced the chain after that read, the batch is rejected whole and the run fails, keeping nothing but the stored files. The next run starts where the last kept report ended.
- **Empty periods are reported** (ruled 2026-12-05, Q168d). A period with no records still produces its documents. A missing period reads as a gap, and an empty one says nothing was open.
- **A check.** A `module` Search, `vdr-report-chain` (`searches/report_chain.py`), lists every gap, overlap, or pair of reports with the same predecessor (`fork`: two reports starting at one instant) in the kept reports of each offering, scheme and kind, in chain order; optional inputs `fedramp_id` and `scheme` narrow it. A clean chain returns no rows.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-period-1 | First Starts At The Configured Start | Implemented | With no chain node, the first `vdt` and `avi` periods start at `reporting_start`. | |
| req-fedramp-20x-vdr-period-2 | Survives A New Configuration | Implemented | After configuration A keeps a report, a new configuration B for the same FedRAMP ID and scheme starts its periods at A's `period_to`, whatever B's `reporting_start`. | |
| req-fedramp-20x-vdr-period-3 | Second Writer Refused | Implemented | Two configurations for one offering and scheme run at once: exactly one keeps its reports, the other's report batch is rejected and its run fails, and the chain shows no overlap. | |
| req-fedramp-20x-vdr-period-4 | Empty Period Reported | Implemented | A period with no records produces three valid documents with `record_count` 0, and the chain advances. | |
| req-fedramp-20x-vdr-period-5 | Failed Run Leaves No Gap | Implemented | A run whose report batch fails after storing files is followed by a run whose periods start at the last kept report's `period_to`. | |
| req-fedramp-20x-vdr-period-7 | A Late Claim Moves No Period | Implemented | A run that claims after another run has advanced the chain starts its periods at the winner's `period_to`, and a run that read the chain before that claim is refused. A first run that claims and then fails leaves the next run starting at `reporting_start`. | Review round 2 on PR #60. |
| req-fedramp-20x-vdr-period-8 | No Inverted Period | Implemented | Run A starts first and pauses before claiming; run B, of another configuration for the same offering, starts later and keeps its reports; A then claims. A's periods start at B's `period_to` and end after it, or A fails; no kept report has `period_from` at or after `period_to`. | Review round 3 on PR #60. |
| req-fedramp-20x-vdr-period-9 | Every Claim And Advance Bumps | Implemented | Runs A and B claim in turn and then both read the same version before either advances: exactly one keeps its reports and the other's report batch is rejected on the version check, and after a run that claims and then fails, `HEADS_VDR_REPORT` still points at the last kept report. | Review round 4 on PR #60, Q170. |
| req-fedramp-20x-vdr-period-6 | Chain Check | Implemented | On a grid seeded with a gap, an overlap and a fork, `vdr-report-chain` lists each, and on a clean chain it lists none. | |

### Explicit Class
----
RID: `req-fedramp-20x-vdr-class-explicit`

Status: `Proposed`

The class decides every deadline, so nothing assumes it (ruled by George 2026-11-24, Q120). The report action takes it from its configuration, and the shipped Searches stop defaulting to `d`.

#### Implementation

- **Searches.** Every shipped deadline, incident and summary Search declares `$fedramp_class` as a required input with no default. A Search run without it is refused, naming the input. The change that builds this retires `req-fedramp-20x-vdr-effective-3` and rewrites the class inputs described in Worst-Case Semantics, Deadlines and Summary Counts, in the same commit as the code; until then those sections describe what ships.
- **The action.** The configuration's `fedramp_class` is an enum of the `fedramp_class` values in the seeded timeframe rows, other than `all`.
- **Re-check before shipping.** Before the first document ships, the timeframe rows are re-read against the current 20x pages, and any change goes through `req-fedramp-20x-vdr-timeframe` with a new `canon_read_at`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-class-explicit-1 | No Default Class | Proposed | Running any shipped Search that uses the class without `$fedramp_class` is refused, naming the input. | |
| req-fedramp-20x-vdr-class-explicit-2 | Rows Re-Read | Proposed | Every timeframe row's `canon_read_at` is on or after the date the report action first ships. | |

### Reports Page
----
RID: `req-fedramp-20x-vdr-page-reports`

Status: `Implemented`

One page listing the kept reports, newest first, so an operator can see what was issued and open it.

#### Implementation

`/fedramp-20x-vdr/reports`, discoverable, in `grift/vdr-reports-page.grift.json` (bundle key `vdr_reports_page`). The bundle is produced by `report_pages.py` from one table of pages, with every entity id read from `grift/vdr-reports-page.ids.json` by a stable key; a key with no id is an error, never a fresh id.

- **Kept Reports** (table panel) on the `vdr-report-runs` runner: one row per run (owner's list, 2026-12-21, Issue# 144), newest first by the latest `generated_at` among the run's reports. A run keeps at most one report of each kind (the report's natural key is the run and the kind). Columns: generated, FedRAMP ID, scheme, period start, then one column per kind under FedRAMP's code (VER-RPT-VDT, VER-RPT-AVI, VER-TFR-MRH) holding that report's record count as a link to `/fedramp-20x-vdr/reports/<kind>?report_id=<id>`, or "none" where the run kept no report of that kind. The run's FedRAMP ID, scheme and period are read from its first report in that order of kinds. A module Search because Gryphon cannot turn a run's reports into columns. The row itself opens nothing: it names up to three reports. Each row also carries `run_id` (the run's id, read from its reports' `tap_run_id`) and, per kind, `<kind>_id`, `<kind>_url` and `<kind>_records`.
- **Period Chain Issues** (table panel) on the existing `vdr-report-chain` runner (`req-fedramp-20x-vdr-period-6`): every gap, overlap and fork, or a sentence that every chain joins.

The download link is on each report's page, not on the list, so the list needs no join to the file.

#### Design

Job: an ISSO or assessor opens the list to see what has been issued, and whether the periods join, then opens one report. A board: one primary list, newest first, the chain check under it.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-page-reports-1 | Lists Kept Reports | Implemented | After two runs, the list holds two rows, newest first, each carrying its three reports' ids, record counts and page addresses; a run that kept no report of a kind has nothing for that kind, and the panel shows "none" there. | `tests/test_report_pages.py` |
| req-fedramp-20x-vdr-page-reports-2 | Chain Issues Shown | Implemented | The chain table reads `vdr-report-chain` and is empty on a clean chain. | |
| req-fedramp-20x-vdr-page-reports-3 | One Producer, Unique Ids | Implemented | The committed bundle equals what `report_pages.py` builds; every id is a UUIDv7 from the registry; every slot has one `USES_PANEL` edge and every panel one `USES_SEARCH` edge; no page or panel slug and no entity id repeats across any of the plugin's bundles. | Shared with the method pages. |

### Reading A Kept Report
----
RID: `req-fedramp-20x-vdr-report-read`

Status: `Implemented`

The report pages show what was issued, so they read the kept file, never the grid as it stands now, and refuse what they cannot read as issued rather than guess.

#### Implementation

`report/summary.py` `load(report_id, kind=)`:

1. The live `vdr_report` with that id. With `kind` (fixed per page), a report of another kind is refused, naming its own kind.
2. The node's `kind` must be one of `KINDS`, and its `(schema_id, schema_version)` the identity of one of that kind's files in `report.schemas.READ_FILES`. Every schema file a kind has ever been written against stays vendored and listed there, newest last, so a report kept under an older schema stays readable (George, 2026-12-18).
3. Exactly one `FILE_CONTENTS` edge into the report; its `sha256` equals the `tap_file`'s; the file's media type is `application/json`.
4. The bytes of the version the `tap_file` records, through `tap_files.services.open_file` with the node's digest and size, as the download route reads them. The viewer needs `files.read` (held by `tap_viewer`); each read leaves the gateway's `FILE_OPERATION` record.
5. `json.loads` (`summary.parse`): a JSON object holding its kind's record arrays (`RECORD_ARRAYS`), else refused. The schema is **not** re-run on read (George, 2026-12-18, Q255 a, amending Q249b): the action validated these exact bytes before keeping them (`schemas.checked`, `req-fedramp-20x-vdr-report-action-4`), and steps 3 and 4 tie the bytes read to the digest and size recorded when they were kept, so a changed byte is refused before it is parsed.

Each refusal is a `ReportUnreadable` with a stable reason. The runners in `searches/report_view.py` raise it, so the panel shows the reason as a stated error; the header runner alone answers bad input with a row (no report chosen, no such report, another kind, cannot be shown as issued) and links back to the list.

**Large reports.** A runner returns every row and the table panel pages them with a true total. There is no cap and no cache: every panel request re-reads the file, checks its digest and size, and re-parses it (George, 2026-12-18: no cache).

Measured 2026-12-18 in a session stack (`ci` boot record, CPython 3.14, a shared 12-CPU host), on documents the action's own builder made, before and after Q255 a:

| Exposures | Kind | Records | Bytes | `open_file` + read | Parse | Schema validation | Cards and rows | One page (six reads) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | vdt | 916 | 557,751 | 3 ms | 3 ms | 117 ms (before) | 3 ms | |
| 5,000 | vdt | 4,561 | 2,777,426 | 4 ms | 13 ms | 592 ms (before) | 17 ms | |
| 20,000 | vdt | 18,212 | 11,091,800 | 15 ms | 62 ms | 2,635 ms (before) | 69 ms | about 16 s (before) |
| 20,000 | mrh | 20,000 | 12,352,977 | 11 ms | 90 ms | 2,607 ms (before) | 73 ms | about 16 s (before) |
| 20,000 | vdt | 18,212 | 11,091,800 | 20 ms | 140 ms | not run (after) | 192 ms | 2.0 s (after) |
| 20,000 | mrh | 20,000 | 12,352,977 | 23 ms | 159 ms | not run (after) | 189 ms | 2.5 s (after) |

The "before" rows ran beside one other stack near 345% CPU; the "after" rows beside three busy stacks (up to 240% each), which is why their parse and projection times are higher. Validation was about 95% of a read before; after, a page view of a 20,000-exposure report is about six times the read, parse and projection, about 2 to 2.5 s of server CPU. The header reads no bytes.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-report-read-1 | Refuses What It Cannot Read As Issued | Implemented | A digest that disagrees with the `FILE_CONTENTS` edge, bytes the store no longer holds, bytes that are not a JSON object, and a document without its kind's record arrays are each refused with a reason that quotes no value. The header reads no bytes, so its state claims only what it checked (the schema is known, the one file's digest matches its record) and never that the document was read or validated. | `tests/test_report_pages.py`, `tests/test_report_summary.py` |
| req-fedramp-20x-vdr-report-read-2 | Known Schemas Only | Implemented | A report whose recorded schema identity is none of its kind's files is refused, naming the identity; every file in `READ_FILES` is vendored and pinned. | |
| req-fedramp-20x-vdr-report-read-3 | Bad Input Is A State | Implemented | No report id, an unknown id, and a report of another kind each give a header row saying so with a link back (and to the right page for another kind); the content panels refuse the other kind naming it. | |
| req-fedramp-20x-vdr-report-read-4 | Not Stated Is Not False | Implemented | A field the document leaves out is `None` (shown "not stated") in every row and is counted apart from a stated `false`; every chart lists every category, at zero too. | |
| req-fedramp-20x-vdr-report-read-5 | Trusts The Write Gate, Not Changed Bytes | Implemented | A read does not run the schema; stored bytes altered after they were kept, at the same size or a different one, are refused by the digest and size check before they are parsed; a document without its kind's record arrays is refused by name; a record missing or mistyping a field a panel reads is refused by name when that panel projects it, never a raw error. The read does not enforce the schema's other constraints (enums, patterns, fields no panel reads): those are the write gate's. The report action is the plugin's only writer of a report node, its file and their `FILE_CONTENTS` edge, and it runs `schemas.checked` before it keeps anything. | George, Q255 a (2026-12-18). Review round 1 on PR #125. `tests/test_report_pages.py::test_tampered_stored_bytes_are_refused`, `tests/test_report_summary.py::TestParse` |

### Report Pages
----
RID: `req-fedramp-20x-vdr-page-report-vdt`

Status: `Implemented`

One profile page per kind at `/fedramp-20x-vdr/reports/<kind>?report_id=<id>` (this section holds what the three share, and the VDT page), and one record page at `/fedramp-20x-vdr/reports/record?report_id=<id>&tracking_id=<providerTrackingId>`, none of them discoverable: each is opened from the list or from a report.

#### Implementation

Core panels only (stat cards, table, chart); no plugin panel type, template or stylesheet. Each slot's `USES_PANEL` edge fixes `kind` (and `by` for a chart, `side` for an mrh table, `only` for a dedicated table). The runners, all in `searches/report_view.py` and registered in the manifest:

| Runner | Rows | Used by |
| --- | --- | --- |
| `vdr-report-header` | one: the node's facts, the state, download, previous, next and list links, and the run and the run configuration each with its name and its page on core's object viewer | header card, links table |
| `vdr-report-cards` | one per card | summary cards |
| `vdr-report-breakdown` | `{label, series, n}` for `rating`, `disposition`, `exposure` or `detected_month` | charts |
| `vdr-report-records` | one per record, in document order; with `only`, the records one summary card counts (`overdue`, `not_evaluated`), by that card's own test | records tables, dedicated tables |
| `vdr-report-record-header`, `vdr-report-record`, `vdr-report-reductions` | the record's report, its fields, its PAIN reductions | record page |

The header is a module Search because previous and next need ordering over the chain, which Gryphon does not have on a joined pattern (tap#298). Previous and next are the reports of the same FedRAMP ID, scheme and kind just before and after this one by period.

Per kind:

- **VER-RPT-VDT.** Cards: records, still open, overdue, not evaluated, not rated, remediated or fully mitigated. Charts: current rating (N0 to N5, not rated), final disposition (Active and FedRAMP's four), internet reachability by likely exploitability (each with not stated), detections by calendar month. Table: tracking ID (to the record page), description, rating, overdue, disposition, detected.
- **VER-RPT-AVI.** Cards: accepted records, still open, overdue, not evaluated, not rated. Charts: rating, disposition. Table: tracking ID, description, rating, acceptance rationale, disposition, detected.
- **VER-TFR-MRH.** Cards: active, accepted, still open, overdue, not rated, remediated or fully mitigated. Charts, stacked by active and accepted: rating, disposition, detections by month. Two tables: active records, accepted records.
- **Dedicated tables.** Each kind page has an Overdue Records table, and the VDT and AVI pages a Not Evaluated Records table, directly under the cards: the same columns as the records table (the not evaluated table shows the evaluation time in place of overdue), holding only the records that card counts. An mrh dedicated table takes both sides.
- **A card opens its table.** The Overdue card, and the Not Evaluated card where the kind has one, shows its figure as a link when it counts at least one record (`value_link_field`, core 0.9.1). The link opens a page of that kind that holds only that table, for the same report: `/fedramp-20x-vdr/reports/<kind>/overdue` and `/fedramp-20x-vdr/reports/<kind>/not-evaluated`, five pages in all. Each leads with one row of links (the whole report, the file, all kept reports) and mounts the same table panel the report page mounts, with the same `only`, so the two cannot differ. A card that counts nothing, and every other card, shows plain text. The dedicated tables stay on the report page too (owner's list, 2026-12-21, items 3 and 4). `WORKAROUND(unified-systems-com/tap#2186)`: a page slot has no anchor, so a card cannot link to the table under it; with one, the five pages go and the card links to the slot.
- **Record.** The record and its report (linked back); every FedRAMP field in the schema's order, not stated where absent; its PAIN reductions.

#### Design

- Jobs. VDT: an ISSO or assessor opens one issued VDT to see how many non-accepted vulnerabilities had activity in its period, how severe and how overdue, then opens a record. AVI: which accepted vulnerabilities had activity, how severe, and why each was accepted. MRH: the whole history since reporting began, as of one moment: how many active and accepted, how they resolved, when they arrived. Record: one record exactly as issued.
- Profiles: the links table first and full width (the file, previous, next, the run, the run configuration, all kept reports), then the header (FedRAMP ID as title, the kind as the kind line, the record count as the figure, then scheme, class, period, generated, reporting start, schema and version), cards, the dedicated tables, charts in pairs, the records last. The run and the configuration are shown by name where the entity has one, else by id, and link to core's object viewer. The header shows no state line (owner's list, 2026-12-21, Issue# 144); the runner still returns `state`. Where a report cannot be shown (none chosen, no such report, another kind, or a file that cannot be read as issued), the header's title is the reason and not the FedRAMP ID (owner ruling 2026-12-27), so the page still says why.
- No panel or page carries a description, and every table offers the Rows selector's All entry (owner's list, 2026-12-21). The links table shows no heading (`hide_header`, core 0.9.1).
- Vocabulary, shared with the method pages: "not stated" for a field the report leaves out; ratings N0 to N5 and "not rated"; FedRAMP's own disposition text, and "Active" where there is none. Tones: bad is overdue, good is remediated or fully mitigated, warn is not evaluated or not rated, muted is not stated or context; a rating is never toned. The one loud element is the overdue card.
- Every count is of the kept document's records. Provider texts (descriptions, rationales) are shown as escaped text, `[removed: <pattern>]` marking a screen cut (`req-fedramp-20x-vdr-mapping-11`).
- Checked in a browser with `scripts/drive-browser drive` on 2026-12-21, on a grid with two kept runs: each kind page, the list and the three exposure pages render with no console error, the links table leads each kind page, and each dedicated table holds the rows its card counts.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-page-report-vdt-1 | Each Kind Reads Its File | Implemented | For each kind, the header names the report and its next report, the tables hold exactly `record_count` rows, each linking to the record page, and each chart's counts sum to `record_count`; every slot fixes its kind and no card or column tones a rating. | Parametrized over the three kinds. |
| req-fedramp-20x-vdr-page-report-vdt-2 | Run And Configuration Linked By Name | Implemented | The header row gives the run and the run configuration each as a name (the id when the entity has none) and the address of its page on core's object viewer; the configuration's text ends with its revision. | Parametrized over the three kinds. |
| req-fedramp-20x-vdr-page-report-vdt-3 | Dedicated Tables Match Their Cards | Implemented | For each kind, the rows `vdr-report-records` returns with `only` are exactly the records the card of that name counts. | Parametrized over the three kinds. |
| req-fedramp-20x-vdr-page-report-vdt-4 | Links First, All Rows, No State Line | Implemented | The links table is the first, full-width band of each kind page; no panel of the plugin switches off the Rows selector's All entry; no header line is labelled State or Run. | |
| req-fedramp-20x-vdr-page-report-vdt-5 | A Card Opens Its Table | Implemented | A card that has a dedicated table and counts at least one record carries the address of that kind's page for that table and report, and every other card none; each such page exists, is not listed among the discoverable pages, and holds a row of links back and the same table panel with the same `only`; the links tables show no heading. | Needs core 0.9.1. |

### Accepted Vulnerability Info Page
----
RID: `req-fedramp-20x-vdr-page-report-avi`

Status: `Implemented`

`/fedramp-20x-vdr/reports/avi`: the VER-RPT-AVI page described under [Report Pages](#report-pages).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-page-report-avi-1 | Reads Its File | Implemented | As `-page-report-vdt-1`, for an AVI report; every table row carries its acceptance rationale. | |

### Historical Activity Page
----
RID: `req-fedramp-20x-vdr-page-report-mrh`

Status: `Implemented`

`/fedramp-20x-vdr/reports/mrh`: the VER-TFR-MRH page described under [Report Pages](#report-pages).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-page-report-mrh-1 | Reads Its File | Implemented | As `-page-report-vdt-1`, for an MRH snapshot: the active and the accepted tables together hold `record_count` rows, and the charts carry both sides. | |

### Record Page
----
RID: `req-fedramp-20x-vdr-page-report-record`

Status: `Implemented`

`/fedramp-20x-vdr/reports/record`: one record of a kept report, described under [Report Pages](#report-pages).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-page-report-record-1 | One Record In Full | Implemented | The record page names the record and links back to its report, shows every FedRAMP field with absent ones marked, carries provider markup as text, and lists its reductions. | |

### Exposure Page Selectors
----
RID: `req-fedramp-20x-vdr-page-view-mode`

Status: `Implemented`

The pages read up to three values from the page address, and every Search on a page declares the ones that page reads, so one address shows one consistent page. Severity By Age reads all three; Most Open Findings reads the scheme and the deviations mode; the exceptions page reads the scheme only.

- **`scheme`**, when the address gives none, is the first scheme by name among those with at least one evaluation on the grid (owner ruling 2026-12-27, Issue# 144, which replaces the no-default ruling of 2026-12-18, Q246c, for the scheme). The selector panel draws the scheme in force as the current choice, and every link it offers carries that scheme, so the address names it from the first click. A grid with no evaluation has no scheme: the data Searches return no rows and the panel says so.
- **`fedramp_class`** has no default (owner ruling 2026-12-18, Q246c, kept on 2026-12-27): a deadline belongs to one class. Only Severity By Age reads a deadline, so only it takes a class; until one is given its data Searches return no rows and the selector panel says to choose one. Most Open Findings counts exposures by level and reads no deadline, so its Searches take no class and refuse one as an input they do not read.
- **Every row.** The data runners (`vdr-exposure-ages`, `vdr-open-by-component`, `vdr-exception-acceptance`) return every row: `max_results` has no default and no ceiling (owner ruling 2026-12-27; it was a default of 1,000 and a ceiling of 5,000). Given, it must be a positive integer, and the envelope says how many rows it left out. The table panel pages the rows; core's chart panel still draws at most 500 rows by its own default and says how many it left out.
- **`deviations`** is `show`, the default, or `hide` (Q241c). An open exposure is a deviation when at least one exception covers every finding still open in it. "Covers" is compliance_core's coverage rule unchanged (`req-compliance-core-exception-coverage`: the exception has a kind, is active, granted and unexpired, and its instance held on a check inside the exception's own `verify_within_hours`), read through the report's own test, `report.grid.covering_exceptions` (Q246b). A falsified instance, one never checked, a check older than the window, and an exception that covers only some of the exposure's open findings hide nothing.
- **The panel.** `vdr-view-mode` returns one row whose `html` field is markup the core html panel cleans and draws: the scheme, class and mode in force, each other choice as a link to the same page with that one value changed and the others kept, and a sentence when something is not chosen or the grid holds no evaluation. It is not JavaScript and it rewrites nothing: a choice is a link (Q246a). The mode in force is always written out, in either mode. The schemes offered are those with at least one evaluation on the grid. `page` must be one of the three page addresses, so a link can only lead to these pages; each page also links to the other two, carrying over the selectors the target reads, and a scheme taken from the address is escaped. The row also says whether the scheme was taken from the address (`scheme_defaulted`).
- **No text.** The three "How To Read This Page" text panels the pages first shipped with hold no text and no header and are mounted last on their pages, where they draw nothing (owner's list, 2026-12-21, Issue# 144). They are not removed, because a seeded bundle cannot take a panel off a page it seeded earlier: leaving the panel out fails the page's exact `page-panels` check against the edge already on the grid, and a `deletes` section is refused because the boot actor holds no `grid.delete` (both seen on a seeded grid, 2026-12-27). `WORKAROUND(unified-systems-com/tap#2131)`: when core gives a bundle a way to retire what it seeded, the three panels go.

Core's page variables (`req-web-page-params`) are Proposed and are not used; nothing in core changes.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-page-view-mode-1 | Runners Registered | Implemented | `vdr-exposure-ages`, `vdr-open-by-component`, `vdr-view-mode` and `vdr-exception-acceptance` are registered from the manifest. | |
| req-fedramp-20x-vdr-page-view-mode-2 | Scheme Defaults, Class Does Not | Implemented | With `scheme` absent or empty, the data runners read the first scheme by name on the grid and return what they return for it by name; on a grid with no scheme they return no rows. With `fedramp_class` absent or empty, `vdr-exposure-ages` returns no rows. A class outside a to d, a mode outside show and hide, a view outside its list, and an input the runner does not read are each refused by name. | Was "No Default Selector" until 2026-12-27. |
| req-fedramp-20x-vdr-page-view-mode-3 | The Mode Is Always Stated | Implemented | The row says when a class is missing, names the scheme in force and whether it was defaulted, offers each other scheme on the grid and each class as a link that keeps the other choices, draws the current choice as text and not a link, and writes out the deviations mode in force with a link to the other. | |
| req-fedramp-20x-vdr-page-view-mode-4 | Links Lead Only Here | Implemented | A scheme from the address is escaped in the markup; `page` outside the three addresses, or absent, is refused. | |
| req-fedramp-20x-vdr-page-view-mode-5 | The Pages Link To Each Other | Implemented | Each page links to the other two and carries over only the selectors the target reads; Most Open Findings shows no class and the exceptions page reads a scheme alone and asks for nothing. | |
| req-fedramp-20x-vdr-page-view-mode-6 | Every Row | Implemented | With no `max_results` a data runner returns every row; with one it returns that many and says how many it left out; a value above the old ceiling of 5,000 is accepted. | |
| req-fedramp-20x-vdr-page-view-mode-7 | Text Panels Emptied | Implemented | Each bundle's text panels hold no text, no header and no description and are the last slot of their page; no bundle carries a `deletes` section. | Parametrized over the two bundles. |

### Severity By Age Page
----
RID: `req-fedramp-20x-vdr-page-severity-age`

Status: `Implemented`

`/vdr/severity-by-age` (owner ruling 2026-12-18, Q241a) plots every open exposure that has a detection time: its age in days since its finding was first detected, against the PAIN level the chosen scheme gave it. It is not the playground's CVSS-by-publication-date chart and shares nothing with it.

**What a point is.** `vdr-exposure-ages`, view `chart`, returns one point row per plotted exposure with `pain`, `rated`, `column`, `age_days`, `deadline_days`, `state` and `state_n`, and its component and owner. The level is `backed_factors`' method-backed PAIN, or N5 with `rated: false` when the scheme has not rated the exposure, the plugin's worst-case rule. The age runs from the earliest `first_detected_at` among the exposure's findings.

**Each point's own deadline** (Q246d). `deadline_hours` for the class, the level and the exposure's own column (`exposure_column` over the two analysis resolutions, an unknown reading as the worst case). This differs on purpose from `vdr-deadlines`, whose v0 bound is the single worst-case cell for every row. `state` is `past deadline`, `within deadline`, or `no deadline` for N0 and N1.

**The bands** (Q246d). The same view returns, before the points, one band row per level N2 to N5: the shortest and the longest of that level's three deadlines for the class. They are read from the seeded timeframe rows, so a change to the rows changes the chart. N0 and N1 have no band.

**The cards.** View `summary` counts the open exposures, those plotted, those past their own deadline, those not rated, those with no detection time (counted, never plotted) and those covered by an exception, which it reports in either mode.

**The page.** Three full-width panels that draw: the selector panel, the cards, and the chart (core's chart panel: two stacked bar series draw the band, a scatter series draws the points, and a piecewise visual map tones a point by `state_n`).

#### Design

- **Job.** Someone answerable for remediation opens it to see which open exposures are past, or close to, their FedRAMP deadline, by level. A board.
- **Summary first.** The cards say what is counted and why anything is missing before the chart is read.
- **Three states.** An exposure with no detection time is counted and not drawn; one the scheme has not rated is drawn at N5 and counted as not rated; nothing chosen is a sentence, not an empty chart.
- **Tones.** A point's colour is its own deadline: red past it, green inside it, grey with none. A level takes no tone. The band is one muted amber.
- **Not verified.** The chart is drawn in the browser, and the browser driver on the build host could not load a page when this was written (Issue# 2052 - tap). The rows and the configuration are tested; that the bands, axes and tones draw as described has not been seen by anyone.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-page-severity-age-1 | A Point's Fields | Implemented | A point carries its age, level, column, its own deadline in days and its state, with its component and owner kind. | |
| req-fedramp-20x-vdr-page-severity-age-2 | Its Own Column | Implemented | Two exposures of one level and one age differ in state when a record says one is not likely exploitable: each is judged by its own column, never by the worst case. | |
| req-fedramp-20x-vdr-page-severity-age-3 | Bands From The Timeframes | Implemented | One band per level N2 to N5, from the shortest to the longest of its deadlines for the class; another class gives other bands. | |
| req-fedramp-20x-vdr-page-severity-age-4 | Low Levels, Unrated, Undetected | Implemented | N0 and N1 have no deadline; an unrated exposure is plotted at N5 and counted as not rated; one with no detection time is counted and not plotted. | |
| req-fedramp-20x-vdr-page-severity-age-5 | Hide Deviations | Implemented | `hide` leaves out exactly the exposures an exception covers whole; a falsified, never-checked, stale, revoked, expired or window-less exception hides nothing, nor does one that covers only some of the open findings; the card counts the deviations in either mode. | Q241c, Q246b. |
| req-fedramp-20x-vdr-page-severity-age-6 | The Bundle | Implemented | The committed bundle equals what `vdr_pages.py` builds and every key has an id; both pages are at their addresses with the selector panel first; the chart is full width with a band and a point series; the bundle imports twice and every field a panel names is one its Search returns. | |

### Most Open Findings Page
----
RID: `req-fedramp-20x-vdr-page-open-findings`

Status: `Implemented`

`/vdr/most-open-findings` (owner ruling 2026-12-18, Q241b) ranks components by the open exposures that name them. `vdr-open-by-component` counts each component's exposures by PAIN level (`n0` to `n5`, `total`, `not_rated`), under the scheme and the deviations rule of the page above; it reads no deadline, so it takes no class. View `chart` has one row per component; view `table` has one row per component and owner kind (`host`, `container`, `program` or `none`). An exposure that names several components counts once under each.

**The page.** Three full-width panels that draw: the selector panel, a horizontal bar chart of the ten components with the most open exposures, stacked by level, and a table of every component by owner kind. A bar, a table row and a component's name each open the component on core's object page (`/object/<type>/component--<id>/`); this plugin has no component page of its own.

#### Design

- **Job.** The same reader asks where the open exposures are concentrated, to decide what to patch first. A board.
- **Ten in the chart, all in the table.** The chart keeps the playground chart's size of ten; the table below it is the complete list, sortable and filterable.
- **Nine count columns.** Component, owner kind, six levels, not rated and total: more than the design-page skill's six, because the owner asked for the stack by level and the owner kind as a column. The number columns are narrow and right-aligned.
- **Tones.** Levels are drawn in one hue from light (N0) to dark (N5): a classification, not a judgement, so no level is red.
- **Not verified.** As for the page above: the rows and the configuration are tested, and no one has seen the chart draw.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-page-open-findings-1 | Ranked And Counted By Level | Implemented | Components come in order of open exposures, each with its count per level, its total and how many are not rated, its entity id and type; `fedramp_class` is refused as an input the runner does not read. | |
| req-fedramp-20x-vdr-page-open-findings-2 | Owner Kind In The Table | Implemented | The `table` view has a row per component and owner kind; the `chart` view has none. | |
| req-fedramp-20x-vdr-page-open-findings-3 | Several Components | Implemented | An exposure that names two components counts under each. | |
| req-fedramp-20x-vdr-page-open-findings-4 | Hide Deviations | Implemented | `hide` leaves a covered exposure out of both views. | |
| req-fedramp-20x-vdr-page-open-findings-5 | The Panels | Implemented | The chart stacks one bar series per level and opens the component on click; the table leads with component and owner kind, ends with the total, and links the component. | |

### Exceptions In The VDR Report Page
----
RID: `req-fedramp-20x-vdr-page-exception-acceptance`

Status: `Implemented`

The report counts an exposure as an accepted vulnerability when an exception of kind `accepted-risk` or `operational-requirement` covers it (`req-fedramp-20x-vdr-mapping`). `/vdr/exceptions` answers the same question per exception.

**The runner.** `vdr-exception-acceptance` returns one row per live exception that covers at least one open exposure whole under a scheme: its name and kind, whether the report counts that kind (`counted`: `yes` or `no`), and how many open exposures it covers. With `exception_id` it returns that one exception, with a count of zero when it covers none. With no scheme given it reads the first scheme by name ([Exposure Page Selectors](#exposure-page-selectors)); only on a grid with no scheme is there no count, and no rows without an id. "Covers" is the rule of [Exposure Page Selectors](#exposure-page-selectors).

**Where it is shown, and why here.** The owner first asked (2026-12-18, Q247b) for a panel on compliance_core's exception register. A page's layout names its slots and core checks them against the page's own edges exactly, so a second plugin cannot add a panel to another plugin's page, and the owner ruled that this is by design (Q257): this plugin depends on compliance_core, so its pages may use compliance_core's pages and panels, and compliance_core never uses this plugin's. So the rows are on a page of this plugin's own, each exception's name links to compliance_core's exception profile (`/compliance/exception?exception_id=`), and the page mounts two of compliance_core's own register panels, the counts by status and the counts needing a look, by the ids compliance_core's `exception_pages` bundle seeds. The two chart pages link here and this page links back, the scheme carried over.

**Its own bundle.** `grift/vdr-exceptions-page.grift.json` (manifest key `vdr_exceptions_page`), separate from the chart pages' bundle, because it names two panels another plugin seeds: a grid must hold compliance_core's `exception_pages` bundle first (first shipped in compliance_core v0.9.10; the floor is now 0.10.0, `req-fedramp-20x-vdr-reach-14`), and the `ci` record seeds compliance_core before this plugin for that reason.

**The page.** Four full-width panels that draw: the selector panel (scheme only: the page reads no class and hides nothing), the table, and compliance_core's two card panels.

#### Design

- **Job.** A reader of the VDR report asks which exceptions stand behind its accepted vulnerabilities, and which exceptions cover exposures without making them accepted. A board.
- **Reuse over copies.** The status and attention counts are compliance_core's panels and Searches, mounted, not re-made, so the two pages cannot disagree.
- **Three states.** The table is counted under the scheme the selector panel shows as in force; on a grid with no scheme the table is empty and the panel says there is none.
- **Tones.** `no` under "Counted as accepted" is muted; `yes` carries no tone, because being counted as accepted is a fact about the report, not a good or a bad thing.
- **Not verified.** No screenshot, as for the other pages (Issue# 2052 - tap).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-fedramp-20x-vdr-page-exception-acceptance-1 | One Row Per Covering Exception | Implemented | Each exception that covers an open exposure whole has a row with whether the report counts its kind and how many exposures it covers; one that covers nothing has none. | |
| req-fedramp-20x-vdr-page-exception-acceptance-2 | One Exception By Id | Implemented | With `exception_id`, that exception is always one row, counted under the first scheme by name when none is given; an unknown or malformed id is no rows. | |
| req-fedramp-20x-vdr-page-exception-acceptance-3 | The Page | Implemented | The page mounts its three panels and compliance_core's two by the ids compliance_core ships under those slugs; the table links each exception to compliance_core's profile page; the bundle imports after compliance_core's and its Searches run. | Q257a. |

### Report Page
----
RID: `req-fedramp-20x-vdr-page-report`

Status: `Retired`

Replaced 2026-12-18 by the three summarizing pages and the record page (George: "249 yes to all"). It showed one report's bytes as escaped monospace JSON on the HTML panel (Q121, waiting on tap#1364); the report page's download is the kept bytes.

### v0 Non-Goals
----
RID: `req-fedramp-20x-vdr-nongoals`

Status: `Proposed`

The plugin does not, in v0:

- ship pages, panels or a layout beyond the report pages (the list, one page per kind and the record page) and the three exposure pages (Severity By Age, Most Open Findings, Exceptions In The VDR Report); it ships no panel type of its own, and the Searches are the surface other pages read;
- mint findings, vulnerabilities, scanners or scan runs, or store a detection time (compliance_core owns them; Issue# 43 - compliance-core-tap);
- store a date: the deadline Searches compute dates on read in the runner, and no node holds one;
- evaluate a finding that has no vulnerability edge, or a resolved one;
- compute the exact deadline for an evaluation with any factor set; v0 shows the worst-case bound (`req-fedramp-20x-vdr-partial`);
- store an effective value, a profile or a roll-up: an exposure stores only references (`req-fedramp-20x-vdr-exposure`), and a PAIN is stored only as a method's backed result (`req-fedramp-20x-vdr-method`);
- score a finding: the formula, weights and thresholds belong to a method plugin such as `stackarmor_vdr`;
- invent a timeframe for PAIN N0 or N1 (`req-fedramp-20x-vdr-low-pain`);
- record the system's class on a node of its own (`req-fedramp-20x-vdr-class`); the report action's configuration names it;
- schedule or seed the coverage snapshot's Search or Schedule (the playground owns both; `req-fedramp-20x-vdr-coverage-snapshot`);
- serve reports to parties outside the instance (`req-fedramp-20x-vdr-fetch`), or send them anywhere (the `regscale` emitter sends findings);
- produce false-positive records, detection cadence, or failures as vulnerabilities (the Backlog rows above).

## Model catalog

Design-time; superseded by the manifest once the owning requirement is `Implemented`.

| Model | Entity type | Category | Rationale |
| --- | --- | --- | --- |
| `vdr_exposure` | `fedramp_20x_vdr__vdr_exposure` | Environment fact | One finding on one component, on one host or in one container, under one owner: the unit every method evaluates. Where the source is known, one vulnerability on one source package's binaries instead (`-exposure-7`). |
| `vdr_evaluation` | `fedramp_20x_vdr__vdr_evaluation` | Judgement | A method's PAIN for one exposure, one per exposure per scheme, kept apart from the scanner's observation. |
| `vdr_timeframe` | `fedramp_20x_vdr__vdr_timeframe` | Reference data | One cell of a FedRAMP table, so the table is data with a cited source. |
| `vdr_report` | `fedramp_20x_vdr__vdr_report` | Run result | The format record of one kept FedRAMP document, minted by the run that made it. |
| `vdr_report_chain` | `fedramp_20x_vdr__vdr_report_chain` | Run state | A guard token per offering, scheme and kind; its version makes the second of two racing runs fail. It holds no period. |
| `network_reachability` | `fedramp_20x_vdr__network_reachability` | Judgement | One analyzer's conclusion on whether one exposure, program, container or host is internet-reachable (`req-fedramp-20x-vdr-reachability`). |
| `likely_exploitability` | `fedramp_20x_vdr__likely_exploitability` | Judgement | One analyzer's conclusion on whether a vulnerability is likely exploited there (`req-fedramp-20x-vdr-exploitability`). |

## Edge types

| Edge | From → To | Properties | Rationale |
| --- | --- | --- | --- |
| `EVALUATES_EXPOSURE` | `vdr_evaluation` → `vdr_exposure` | none | Which exposure an evaluation judges; replaces `EVALUATES_COMPLIANCE_FINDING`. |
| `EXPOSES_COMPLIANCE_FINDING` | `vdr_exposure` → `compliance_finding` | none | The finding an exposure is of (each of them, for a source exposure). |
| `AFFECTS_COMPONENT` | `vdr_exposure` → package or library (open) | none | The component the finding is on (each binary, for a source exposure). |
| `RUNS_IN_CONTAINER` | `vdr_exposure` → the container (open: any node that runs an image) | none | Where the vulnerable code runs. |
| `OWNED_BY_PROGRAM` | `vdr_exposure` → `computing_core__program` | none | The program that owns the component, when one does. |
| `OWNED_BY_HOST` | `vdr_exposure` → `computing_core__host` | none | The host that owns the component, when no container or program does (`reach-17`). |
| `CITES_INPUT` | `vdr_evaluation` → any node (open) | `factors` (`pain` only) | What a method computed its PAIN from, one edge per input; backs a method-set value. |
| `CITES_METHOD_INPUT` | `vdr_evaluation` → any node (open) | `factor` | Retired in v0.4.0 (`req-fedramp-20x-vdr-method-9`): nothing writes it and it backs nothing; declared so old rows can be read and deleted. |
| `FILE_CONTENTS` | `tap_file` → `vdr_report` | `sha256` | Core's edge from a stored file to its format record; this plugin uses it, it does not declare it. |
| `HEADS_VDR_REPORT` | `vdr_report_chain` → `vdr_report` | none | The last kept report of a chain, so the head points at what it claims. |
| `ANALYZES_EXPOSURE` | `network_reachability`, `likely_exploitability` → `vdr_exposure` | none | An analysis record's target at level 1, the most specific. |
| `ANALYZES_PROGRAM` | `network_reachability`, `likely_exploitability` → `computing_core__program` | none | An analysis record's target at level 2. |
| `ANALYZES_CONTAINER` | `network_reachability`, `likely_exploitability` → the container (open) | none | An analysis record's target at level 3. |
| `ANALYZES_HOST` | `network_reachability`, `likely_exploitability` → `computing_core__host` | none | An analysis record's target at level 4. |
| `CITES_ANALYSIS_EVIDENCE` | `network_reachability`, `likely_exploitability` → `compliance_evidence` | none | Evidence an analyzer cites, for audit; never read by the resolution. |

## Reference data

| Document | Contents | Seeded by |
| --- | --- | --- |
| `grift/timeframes.grift.json` | The 53 `vdr_timeframe` rows. | `import_plugin_grift` |
| `data/fedramp/` | FedRAMP's three VDR document schemas and their common definitions, vendored byte for byte with source URLs and digests. | Loaded by the report action |
