# Changelog

## [0.9.2](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.9.1...v0.9.2) (2026-12-31)


### Bug Fixes

* accept computing-core 0.18 ([941dd16](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/941dd161d775b7a5d199ca7ef32ec7ef3edc9ee6))
* accept computing-core 0.18 ([39232e6](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/39232e64393af0c550494fad5177090986c91c3c))

## [0.9.1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.9.0...v0.9.1) (2026-12-31)


### Bug Fixes

* a clock, a reduction and a citation stay on the runner that found the finding ([e79aca0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/e79aca01ec61821a6dd4c3dce74b7b7f4f393346))
* a finding that left with no fix is not remediated, and a moved finding keeps its clock ([8b0acf0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/8b0acf025d9210885bd979cc50791687e3f9cb70))
* a finding that left with no fix is not remediated, and a moved finding keeps its clock ([47c7b39](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/47c7b3938a3a56ef564b20e774f75f830a0e75d1))
* a past-dated report still cites a vulnerability deleted since ([8ed2813](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/8ed2813ce0d6e90bbc2c600c4eefc6e4ba1b04dd))
* a same-run pair stays simultaneous in a past-dated report after one edge is removed ([3739699](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/3739699e444c5ff593f28b60cc0cc03e26997b14))

## [0.9.0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.8.0...v0.9.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* requires tap >=0.10.0-rc.1, compliance_core >=0.10.0 and computing_core >=0.17.0; a grid made by an earlier tap cannot be booted. The VDR report's key field is tap_run_id, not run_id.

### Bug Fixes

* run on tap 0.10 ([c63faef](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/c63faef2daf900da7fa8baf438c4f1e85eea2f78))

## [0.8.0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.7.3...v0.8.0) (2026-12-29)


### ⚠ BREAKING CHANGES

* **pages:** the plugin needs tap 0.9.1 or later. On an older core the boot refuses the plugin at its manifest floor.

### Features

* **pages:** a card opens its table, the links row shows no heading; core floor 0.9.1 ([f9fc539](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/f9fc5398a9475ba61f8ffcd336e5d913e3b1040b))

## [0.7.3](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.7.2...v0.7.3) (2026-12-28)


### Bug Fixes

* **report:** read every subject's history in one many-subject read ([#152](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/152)) ([db77fd0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/db77fd051155afd463e8ee1215892697eb2dbb7b))

## [0.7.2](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.7.1...v0.7.2) (2026-12-28)


### Features

* **pages:** one row per run in the reports list, scheme chosen by default, every row, no how-to-read text ([ac41292](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/ac4129254f4bfed6cfeb5f710aadd7251ddc40c4))
* **pages:** one row per run in the reports list, scheme chosen by default, every row, no how-to-read text ([273d39f](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/273d39f9bf015d1fff6eaa94039f85c1423f5451))

## [0.7.1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.7.0...v0.7.1) (2026-12-21)


### Features

* **pages:** links first with run and configuration, dedicated overdue tables, every table shows all rows ([b170ae7](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/b170ae7ca4e7187380b02be88dafd6eca2f585e3))
* **pages:** links first with run and configuration, dedicated overdue tables, every table shows all rows ([e1f26c0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/e1f26c05b6f1fd4859e87a1c86213a4e0f1fc56b))

## [0.7.0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.6.4...v0.7.0) (2026-12-20)


### ⚠ BREAKING CHANGES

* **report:** the vdr_report configuration has a new required setting, consolidate_host_groups (a list of host_group_type and stable_id pairs; an empty list consolidates nothing). CONFIG_SCHEMA_VERSION is 2. A stored version 1 configuration is migrated by core when it is next read; a boot profile or bundle that writes one must name the field.

### Features

* **report:** consolidate a named host group's duplicate records into one ([e42b67e](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/e42b67e3d0ea814e271928662d6d17ea272adf3d))


### Documentation

* **spec:** a consolidated id carries every discriminator of the grouping (PR [#141](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/141) review) ([62fe816](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/62fe8168edbcafcd79ba7ab6cfdcd8f3443dbe40))
* **spec:** a host that leaves a consolidated group keeps its clock (PR [#141](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/141) review, round 2) ([e6538cf](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/e6538cf38efae0aedc9a53045562437a50356e7b))
* **spec:** consolidated ids are unique per record; say how much of VER-EVA-GRV is adopted (PR [#141](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/141) review) ([3e1cf57](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/3e1cf578ccd991fd6a2e80946821fd551ae9e031))
* **spec:** host group consolidation becomes a report-time pass (owner ruling on PR [#141](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/141)) ([b2b7791](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/b2b779170d376e5768f941445cdeca55d6b3a646))
* **spec:** propose host group consolidation (VER-EVA-GRV) ([3d61753](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/3d617537506e7ca4275de5f38f6cbd68381aa08c))
* **spec:** propose host group consolidation as a report-time pass (VER-EVA-GRV) ([76b564a](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/76b564a7aeb9a520ce840bedd78615ae118a20c7))
* **spec:** rated and unrated members never merge; record the owner's answers (PR [#141](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/141)) ([505ebe0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/505ebe07d6674f23e87a58b8dae4072f9dbd84dc))
* **spec:** say who may declare a consolidation and how it is made visible (PR [#141](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/141) review) ([fb5f374](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/fb5f3743ac8f1f9dfe5d2283876ace6658925aa9))

## [0.6.4](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.6.3...v0.6.4) (2026-12-19)


### Bug Fixes

* **kev_epss:** keep the exploitability record on a superseded exposure ([8d61c7a](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/8d61c7a81cbf1d033da3d74a8fe5d673e2b3747b))
* **kev_epss:** keep the exploitability record on a superseded exposure ([64a7d0d](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/64a7d0d9476f7d938a1347dc5301939ce783f75b))

## [0.6.3](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.6.2...v0.6.3) (2026-12-19)


### Bug Fixes

* **collector:** stale supersession marks are removed before any close (review round 2) ([af456b4](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/af456b4adf8d55f8a8d5784303a3c7d4e458eacb))
* **report:** a re-keyed exposure is superseded, never reported Remediated ([4a7ae5b](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/4a7ae5b27d5048b4849fe89035eba42123afbedd))
* **report:** a re-keyed exposure is superseded, never reported Remediated ([c95a756](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/c95a7560463ce6731336d4fd09324c0c5eac4093))
* **report:** supersession marks are read as of the report instant, and never outlive a reopen (review round 1) ([97fd799](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/97fd7999c306fed5a4e37ff1e1cbf2b7948a1845))

## [0.6.2](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.6.1...v0.6.2) (2026-12-18)


### Bug Fixes

* read a kept report without re-running its schema ([00bc8e8](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/00bc8e82ed42576a9e75bcd2c0969611eacb7b2b))

## [0.6.1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.6.0...v0.6.1) (2026-12-18)


### Features

* a host whose release is unknown says so: distro_version_unknown ([69964fe](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/69964fe0a7be8298fb9192467fcf3cf26a7e8966))
* a host whose release is unknown says so: distro_version_unknown ([ae82eea](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/ae82eea3243ed2037c0fbefa24b83a68fdb55cf7))
* report pages that read each kept VDR report as issued ([3e934c9](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/3e934c9fb04b367da8d2e09d5d47f0941ac22bd0))
* report pages that read each kept VDR report as issued ([67659ee](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/67659ee8c8c93ac6c292df22e4c98d76ed119cae))
* Severity By Age, Most Open Findings and Exceptions In The VDR Report pages ([#124](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/124)) ([f39285c](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/f39285c6ae26ddfea2ee102a196bcc74ce16fd5f))


### Bug Fixes

* hold the manifest's computing_core floor at 0.16.4 too ([1df39af](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/1df39af428011cbbfc3b6a8aab759bf0d288df3a))
* the report header claims only what it checked ([a9ea524](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/a9ea5246bf2fc58cf5774a9942310e244996c6d3))

## [0.6.0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.19...v0.6.0) (2026-12-18)


### Miscellaneous Chores

* release 0.6.0 ([f621750](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/f621750d4a9a53926ad028e5f7a34d70afabc830))

## [0.5.19](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.18...v0.5.19) (2026-12-18)


### Bug Fixes

* the report reads every record as of generated_at, evaluation links included ([bf105ab](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/bf105ab60eefe774f97b05c709578c7d8617f7dd))

## [0.5.18](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.17...v0.5.18) (2026-12-18)


### Features

* analysis records for reachability and exploitability, and the kev_epss_exploitability action ([2a8f246](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/2a8f246bc448ec6b2efa1ebcbb5668fb4c584bbc))
* analysis records for reachability and exploitability, and the kev_epss_exploitability action ([77f7b0f](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/77f7b0f4ea5e4f6f5fb7128839bed51429b8acc1))


### Bug Fixes

* index the unbounded record keys by hash only, so no btree refuses a long key ([8acf6f2](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/8acf6f23a18fef7694a3f6b01539ba0f385312a3))


### Documentation

* record the kev_epss_exploitability deadline measurements, awaiting approval ([b019547](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/b0195473c8286d32c4804f52bf1ef572db1945be))

## [0.5.17](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.16...v0.5.17) (2026-12-17)


### Bug Fixes

* accept fedramp_class in upper case ([92541a1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/92541a174b7099071482a468129a005a800a3405))
* accept fedramp_class in upper case ([bc3ccfd](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/bc3ccfdae778e9a99018256919435ad970f98765))

## [0.5.16](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.15...v0.5.16) (2026-12-17)


### Features

* count a vulnerability once per source package on a runner ([eefacc5](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/eefacc55a99e4b843513b7e28928c7632573c49b))
* count a vulnerability once per source package on a runner ([c856033](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/c8560338ed5af472b8fcba2120cb57984584521f))


### Bug Fixes

* count a finding in one open exposure after a partial re-key ([70ef6e1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/70ef6e11019e955b59f8e8df3dddbee5899b36ca))
* read a source exposure's findings as of the report instant ([08b786f](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/08b786fccd994a5ba310997e1fc68d67b1ef5468))

## [0.5.15](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.14...v0.5.15) (2026-12-16)


### Bug Fixes

* raise the tap floor to v0.8.0 and run CI on the latest dependencies ([04123b0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/04123b0031bac7ebba569b1ea8250c854dfd831e))
* raise the tap floor to v0.8.0 and run CI on the latest dependencies ([496520d](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/496520d4b78c3d8a584bc38627b8f699f16e1156))

## [0.5.14](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.13...v0.5.14) (2026-12-13)


### Features

* reach follows an image index to its platform images ([a30d84b](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/a30d84bb22e24f780be2525920a2d7a419d85063))
* reach follows an image index to its platform images ([82a7f70](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/82a7f708eebc9525b6ae7b84853eb7fe3380fd37))

## [0.5.13](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.12...v0.5.13) (2026-12-13)


### Bug Fixes

* run on computing-core 0.16.1 ([097a91e](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/097a91e9ae8a4f5ee26a949391b879222f61d2c6))
* run on computing-core 0.16.1 ([5cd1b89](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/5cd1b891b381d58c2ea27d2940d935cb5b6b0f38))

## [0.5.12](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.11...v0.5.12) (2026-12-12)


### Bug Fixes

* VdrReport renamed Fedramp20xVdrReport so it installs beside fedramp_20x_ksi ([dcb3f11](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/dcb3f1183a625cec0a43896d257b37d76975062b))
* VdrReport renamed Fedramp20xVdrReport so it installs beside fedramp_20x_ksi ([d2ef774](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/d2ef774bb2a01189980e54cbdfca8007a0a6a257))

## [0.5.11](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.10...v0.5.11) (2026-12-12)


### Bug Fixes

* a stored UUID field validates as its text, so a service write is not refused ([ce845a9](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/ce845a9061ff0cb40d6f19e2ee800857419e735e))
* a stored UUID field validates as its text, so a service write is not refused ([412940f](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/412940f3029310309320f7f121fc5df7135a1a2e))

## [0.5.10](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.9...v0.5.10) (2026-12-12)


### Features

* a withdrawn finding gets its own disposition, never remediated ([a64ad1a](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/a64ad1a6189e3435edb48169f5ec5b7702d89772))
* a withdrawn finding is its own disposition, never remediated, and leaves the reports ([21d66b4](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/21d66b4e8fd659c09ef6d3224ac3c1e241fd625d))
* leave withdrawn exposures out of the reports, on compliance_core 0.9.6 ([fe77fe5](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/fe77fe527fc882b69adaacb1dfce3cfd2ce23fce))


### Bug Fixes

* a finding resolved before it was withdrawn stays remediated ([5f5f023](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/5f5f0233e8abdd08f624b1c491efa257dba8dda5))

## [0.5.9](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.8...v0.5.9) (2026-12-11)


### Bug Fixes

* the report reads every history as of its generated_at ([d0013fa](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/d0013faf3803c25a232f8935c2b81f925fcafe8b))
* the report reads every history as of its generated_at ([395b41b](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/395b41b14e97a51a07c29850496047540ffc1671))

## [0.5.8](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.7...v0.5.8) (2026-12-11)


### Features

* reach rows and the report cite vendor VEX statements ([da007ee](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/da007ee2ffb8afec0a07352aad4d35a3362584e4))
* reach rows and the report cite vendor VEX statements ([67ae596](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/67ae596ea2660b60685c71501919e56fac0679fc))


### Bug Fixes

* the VEX join fails closed on a mixed OS host or two source names ([e803bad](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/e803bad6dd9a9483d4c6c9763a1cc8972861e307))


### Documentation

* spec the VDR side of VEX, reach rows cite vendor statements ([c29cb47](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/c29cb470230ae7e7ee954e000e5d9ce3b37fba3e))
* spec the VDR side of VEX, reach rows cite vendor statements ([1f047d7](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/1f047d7b95ab624d13f1cfb741152a25bf882ab5))
* the report cites every VEX status; two OS tokens on one host join nothing ([8dd8796](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/8dd8796e668e36d0935d879f77acfd37ac9ef5ea))

## [0.5.7](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.6...v0.5.7) (2026-12-11)


### Bug Fixes

* accept computing_core 0.14.x and pin CI to v0.14.1 ([86c4bd6](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/86c4bd6208e794ee998e7b41e466d61996629624))
* accept computing_core 0.14.x and pin CI to v0.14.1 ([831805a](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/831805ace95d993553d273247da2a466f7e67dd9))

## [0.5.6](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.5...v0.5.6) (2026-12-11)


### Features

* the vdr-report-chain check, and the chain's race and failure paths tested (SAV-7 follow-up) ([1b62a53](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/1b62a53bb039b7401db172abf81327ae17a01fc9))


### Bug Fixes

* a report nested inside a longer one makes no false gap in the chain check ([e3a2b6c](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/e3a2b6c1f11becccd408ae1834ca5d87346f4ce6))

## [0.5.5](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.4...v0.5.5) (2026-12-11)


### Features

* the report action's DEADLINE is the approved 30 minutes ([7523952](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/752395217fccb476b2df9ea650f575df61b18e90))
* the vdr_report action builds, validates and keeps the three VDR documents (SAV-7) ([d4c1edd](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/d4c1edd052a431c957e8411c32ea36c4a937c038))

## [0.5.4](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.3...v0.5.4) (2026-12-11)


### Features

* a no-owner reach row says why it has no owner ([42758ca](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/42758ca4a2381935f89c000c8fa1cd2e6a3fcb6c))
* a no-owner reach row says why it has no owner (SAV-6, SAV-4 V2) ([1bad1a1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/1bad1a171f3ef3b62b4083e266edaeb7e561c337))

## [0.5.3](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.2...v0.5.3) (2026-12-10)


### Bug Fixes

* migrate the owner_kind help text that now names host ([3c785f0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/3c785f0b399a78b7ee8e801d56687e557ce66380))
* reach owns a finding on the host it was found on (SAV-1) ([5417579](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/54175791d148b95f00f6e394d1966b75fc2b92d2))
* reach owns a finding on the host it was found on, and a host owns with no container ([78db2a1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/78db2a1655d6d8ef122f11c1f86e553154bee7fb))

## [0.5.2](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.1...v0.5.2) (2026-12-07)


### Bug Fixes

* raise the tap floor to v0.7.1 with compliance-core 0.9.3 and computing-core 0.13.1 (tap[#1760](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/1760)) ([509a587](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/509a58725e92bd4614ad3394c9e65722f5d25ed3))
* raise the tap floor to v0.7.1 with compliance-core 0.9.3 and computing-core 0.13.1 (tap[#1760](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/1760)) ([2f6b5a5](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/2f6b5a565f8424730d6dea12918a675494a1a798))

## [0.5.1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.5.0...v0.5.1) (2026-12-05)


### Features

* **report:** one validate-all gate returning schema identities (PR [#62](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/62) round 2) ([39c6a89](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/39c6a8965115313b4cf923b87cee8b4286a350bd))
* **report:** pinned FedRAMP schemas and the pure report core ([a273bca](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/a273bcaad5b00a938be6999f2a6c38a86a279bc5))
* **report:** pinned FedRAMP schemas and the pure report core ([0aa09f7](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/0aa09f7d86728108809797f4db63d7fa03ac3901))


### Bug Fixes

* **grift:** seeded CARES nodes inherit their dimension from core ([c64ab3c](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/c64ab3c5f95180fc711995ab0d9749b2910ae819))
* **grift:** seeded CARES nodes inherit their dimension from core ([35534cb](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/35534cb299f9c07438738cc4221b009a398b9cdb))
* **report:** exempt the operator URI by path; never echo a dirty tracking id (PR [#63](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/63) round 1) ([7170658](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/717065877d53abf0de6d72825b74bdc8fb690e45))
* **report:** extended-length UNC paths; screen property names (PR [#63](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/63) round 2) ([d54b567](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/d54b5675390cb4726386f4c40ec310c57b884604))
* **report:** screen before validating; schema errors never quote values (PR [#63](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/63) round 3) ([36d1e47](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/36d1e47b96f956158e089c735da5653a0215279e))
* **report:** single-label host:port, configured MAV days, malformed URI (PR [#62](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/62) round 1) ([b921bb3](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/b921bb324b718bdcdb1b1286afa5c82cd4fd662a))
* **report:** the gate requires all three documents; mrh shares the self-test limit (PR [#62](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/62) round 3) ([571305a](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/571305af3a49fc9b6a0afd00d811f33e70ae2c7e))
* **report:** the gate screens every string; UNC paths and scheme-less URLs ([fdf36bc](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/fdf36bcc3ebda94b48c5637e966c9cff3ab1c6cf))
* **report:** the gate screens every string; UNC paths and scheme-less URLs (PR [#62](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/62) round 4) ([fa8fea8](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/fa8fea8835e5c218f30f1c85de0e49e17f93d71e))


### Documentation

* **spec:** chain is a guard token, transitions from history, no implemented drift (review round 2) ([a78add6](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/a78add6eabd9b5c73e73cc64af6dfcb4f8186d11))
* **spec:** period end at claim read, latest reclose, disjoint dispositions (review round 3) ([9f3df0d](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/9f3df0d1950ada58a4afeb698c6d1abf1841ba2a))
* **spec:** report unevaluated exposures, every chain claim bumps ([c52f850](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/c52f85001537a8019c83188a787ed42a9bf0cb9c))
* **spec:** report unevaluated exposures, every chain claim bumps (PR [#60](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/60) round 4) ([3a353af](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/3a353af43fb384dc111d9b9756fc4f18eeb1ec37))
* **spec:** screen provider texts, safe unique report paths (review round 1) ([50fe3ba](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/50fe3baa5d4eee2909a5ba33135039320d68afb9))
* **spec:** the advance bumps too, so one winner per read version (PR [#61](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/61) round 1) ([75bc135](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/75bc135a262cd306fa34f1f312b3b7b42c2fa37f))
* **spec:** unevaluated coverage spans closed and mrh records (PR [#61](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/issues/61) round 2) ([faae4b1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/faae4b114f1f11c44772e8ac869288f1785dcca6))
* **spec:** VDR report as a CARES action ([f86fc6a](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/f86fc6aa32b849e7679eb46ffb9e795e63e9e48e))
* **spec:** VDR report as a CARES action ([741d4fa](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/741d4fa971c2283ab35127d7c1d3f483a152dcfc))

## [0.5.0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.4.0...v0.5.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* collectors report through core's run report

### Features

* collectors report through core's run report ([4c7dc68](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/4c7dc68e50bc3c30869e0ea71a20db5d38b418d2))

## [0.4.0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.3.1...v0.4.0) (2026-11-30)


### ⚠ BREAKING CHANGES

* register_method requires documented_defaults; a method cites inputs with CITES_INPUT and names defaults in method_defaults; CITES_METHOD_INPUT backs nothing.

### Features

* method defaults and the run configuration are columns; one CITES_INPUT edge per input ([9ed38f4](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/9ed38f4d34bec765cf4ba217750088e89397173c))


### Bug Fixes

* a run configuration is recorded as its id and version, or neither ([12fa275](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/12fa2755ec19cc9d7fc98ffc9a8a4c51a40e01bc))

## [0.3.1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.3.0...v0.3.1) (2026-11-30)


### Bug Fixes

* pack closes apart, so a close commits only after every opening batch ([319e763](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/319e7630130a35404651334372016dde4a084af5))
* write vdr_exposures and vdr_max runs in bounded batches, one document each ([1797e4a](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/1797e4ada869b1f573f03f74ade0d4ddee0218ff))
* write vdr_exposures and vdr_max runs in bounded batches, one document each ([31b0ecc](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/31b0ecca348045fab2f76ace7fd5af4177e2fe14))

## [0.3.0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.2.0...v0.3.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* vdr_evaluation's natural key and its edge change (EVALUATES_COMPLIANCE_FINDING is removed), and backed_factors takes exposure ids and returns pain. Pre-users: the grid is reloaded, not migrated.

### Features

* evaluate per exposure; methods register their scheme and back what they set ([bc04f81](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/bc04f818287a2481a3dfa8179842a8463c0a59a9))
* register_method requires accepts_evidence; evidence backs nothing on a scheme that refuses it ([7a50e94](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/7a50e94e33961f696550166dd14e5b2b6061eb1b))


### Bug Fixes

* a person's evidence counts only on an evaluation made since the exposure opened ([1234e33](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/1234e33ce043229fe917c1a39c0592bef67d96b7))
* depend on computing_core v0.13.0, the first release that keys program ([e4f3245](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/e4f3245794a38acf81ff9581784df16755a08c15))
* migration 0002 refuses a database that holds old-shape evaluations ([60235ab](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/60235ab2336d03819c6e2f93706333a0bf4ff647))
* programs are referenceable under computing_core's program key ([ae138d1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/ae138d187cf4832bbd8852bee0f93c2671099be7))


### Documentation

* **spec:** a method's default cites its policy record; shared system facts stay with their substrate; class is never on an evaluation ([05d4cac](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/05d4cac70f0026d2d1182b12891f852b1f976bd5))
* **spec:** an exposure records opened_at; a method's judgement counts only if made since (PR# 47 - fedramp-20x-vdr-tap review 4) ([329175f](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/329175fa4b6459509e624ffdcadb965f1a5bb268))
* **spec:** backing ACs agree with method-3; closing needs a confirming read; degraded keys merge visibly (PR# 47 - fedramp-20x-vdr-tap review 2) ([e5db5b6](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/e5db5b670e8ee3898f53588c7150317452e04efa))
* **spec:** closing from the finding read needs a direct confirming read; redefined incident criteria await the build (PR# 47 - fedramp-20x-vdr-tap review 3) ([cda792b](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/cda792bb898dfce4f126362159c00c5b10f19f41))
* **spec:** exposures close only on evidence; a registered method binds its scheme; unreferenceable rows degrade (PR# 47 - fedramp-20x-vdr-tap review 1) ([60a1c0b](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/60a1c0bf80fffc2585da249eb1dbefeca46f3bf3))
* **spec:** grid write access is the v0 trust boundary for method results; authenticated method writes are Backlog ([0700eed](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/0700eed2d3f344e9e3b277c9ab47f72630cd5628))
* **spec:** mark the criteria the normalized-results build now tests as Implemented ([e928637](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/e928637dd5a070acbc65b497196869256692f850))
* **spec:** register_method declares accepts_evidence; a person's evidence backs nothing on a method's own scheme (PR# 47 - fedramp-20x-vdr-tap review 5) ([bd00f85](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/bd00f85d6d32690046aa737fc63f48f873328585))
* **spec:** VDR results are normalized per exposure; methods write their scheme's evaluation ([630b524](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/630b5241b4d14f29db76e53d5124ba4c8e6cb01a))

## [0.2.0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.1.9...v0.2.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* needs TAP >= 0.6.0 and compliance_core >= 0.9.0; a database holding the pre-reset chain must be reloaded.

### Features

* reset to one 0001_baseline at the TAP 0.6.0 floor ([49861ea](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/49861ea8f4f6aa5892f805ba62caa863e5171325))
* run configurations: vdr_max and coverage_snapshot cut-over ([46c3767](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/46c3767d457240fc68ebb17fe50a79ebe24c9e30))


### Bug Fixes

* drop formatter churn and correct the workflow-pin comment (PR 44 review) ([7b45da5](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/7b45da5db039bef221d9db8731625c16a28d6ec7))

## [0.1.9](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.1.8...v0.1.9) (2026-11-25)


### Bug Fixes

* ship the history event-time migration on the tap v0.5.0 floor ([5cc0147](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/5cc01477b787f305150906bca7e52d47d6d4416e))
* ship the history event-time migration on the tap v0.5.0 floor ([d37d331](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/d37d331b1d68cfa411df31c94ccc02f24adfdabf))

## [0.1.8](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.1.7...v0.1.8) (2026-11-25)


### Bug Fixes

* **grift:** write the format "1" header from core's build_header in the VDR max collector ([520f38e](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/520f38e57837f0d99533adb7e3a9144b439da974))
* **grift:** write the format "1" header from core's build_header in the VDR max collector ([d2d28b0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/d2d28b06fe0cec752dc45aa1528d366a0e009c4f))

## [0.1.7](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.1.6...v0.1.7) (2026-11-24)


### Features

* declare event time for every model (tap v0.4.7) ([8ff24dc](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/8ff24dc873ddf8a38fafab2ea9883b7fc24f3e33))
* declare event time for every model (tap v0.4.7) ([36581f4](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/36581f4f404ddf5bdf9d9b443f8e9cf3281f1cb6))

## [0.1.6](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.1.5...v0.1.6) (2026-11-16)


### Features

* declare Dimension nodes for fedramp.rule and vdr.scheme ([b4b7364](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/b4b7364e1e69a625e6e6f37e5d54c93e5b4306ca))
* declare Dimension nodes for fedramp.rule and vdr.scheme ([6dd0417](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/6dd0417141edad1dd9abd63b9cc303e65561e2ba))


### Bug Fixes

* **ci-record:** pin compliance_core v0.8.12 and computing_core v0.10.8 ([cdd3354](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/cdd33540bb155aeb521386b85ecc7b66d11f6ef2))
* **ci-record:** pin compliance_core v0.8.12 and computing_core v0.10.8, the releases that carry their Dimension seeds ([a70a2c1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/a70a2c11de3796fd4e8552ae7cb8a464929f2d80))

## [0.1.5](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.1.4...v0.1.5) (2026-10-22)


### Features

* **fedramp_20x_vdr:** vdr-summary counts and a one-finding filter ([a6ad153](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/a6ad153a12e934c1f9c51a767b7dd6a5497815b0))
* **fedramp_20x_vdr:** vdr-summary counts and a one-finding filter ([0290a89](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/0290a8912f3d9d72e93691430e407e191cfe7446))


### Bug Fixes

* **fedramp_20x_vdr:** vdr-summary reads the open evaluations once ([9db11bf](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/9db11bf63dbf2044de8dbcb6678329eb1dd71694))

## [0.1.4](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.1.3...v0.1.4) (2026-10-21)


### Features

* **fedramp_20x_vdr:** the coverage snapshot collector records two Searches ([d65d9ba](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/d65d9ba3c0f4133be7c83a59d54c52c5bd5c79eb))
* **fedramp_20x_vdr:** the coverage snapshot collector records two Searches ([2746144](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/27461441bb7f082c3c5f8f02c2c7294dd10c9774))


### Documentation

* **spec:** the coverage snapshot collector records two Searches ([8e89369](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/8e893699579d7cc1bdc0ebfe8817f1a74a08a2ba))
* **spec:** the coverage snapshot collector records two Searches ([e5cb207](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/e5cb2074d761a438c89c09d557e4326a9c69086e))

## [0.1.3](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.1.2...v0.1.3) (2026-10-21)


### Features

* **fedramp_20x_vdr:** the deadline and incident Searches ([1b6427b](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/1b6427bb710ee8b304c6a62137c4576f09b5ac3f))
* **fedramp_20x_vdr:** the deadline and incident Searches ([2e9faa1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/2e9faa10c9b24274ee3f3e4b8acd6f57389145f5))


### Bug Fixes

* **fedramp_20x_vdr:** validate the clock Searches' inputs; most overdue first ([670c713](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/670c7135cd8e2a5c84e912c079c306473602a10b))


### Documentation

* **fedramp_20x_vdr:** bring the requirement table in line with the clock Searches ([d597137](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/d5971377e133028f260622d6b2c1796b1e2f4694))
* **fedramp_20x_vdr:** the deadlines row no longer depends on Gryphon date arithmetic ([343c749](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/343c74982c4bfcd0baee68698547461eb1f1894a))

## [0.1.2](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.1.1...v0.1.2) (2026-10-21)


### Features

* **fedramp_20x_vdr:** finding reach, PAIN levels, the deadline lookup and backed factors ([1070103](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/1070103d61cc3619e8b449268df7fcaf5347f80d))
* **fedramp_20x_vdr:** finding reach, PAIN levels, the deadline lookup and backed factors ([38b49ae](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/38b49ae7ad767dfa49d17de16cf36f08f994ff6a))


### Bug Fixes

* **fedramp_20x_vdr:** no silent truncation; component identity; unknown reads as worst case ([0885b28](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/0885b28f07448a7643b7bd6ba7b642e4eb3271d6))


### Performance Improvements

* **fedramp_20x_vdr:** walk each container's programs once ([b6049fd](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/b6049fd5ca8624cd4d46dfbae6ca0dec6f9a9dc1))

## [0.1.1](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/compare/v0.1.0...v0.1.1) (2026-10-21)


### Features

* **fedramp_20x_vdr:** an evaluation carries a scheme; vdr_max writes max ([459bbbd](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/459bbbdc2d4256ce2a3005b401fd57ead5af6986))
* **fedramp_20x_vdr:** an evaluation carries a scheme; vdr_max writes max ([280b1b3](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/280b1b3ab0f598af4c59dfcda0d88f72b58282da))


### Bug Fixes

* **fedramp_20x_vdr:** the migration normalizes a stray vdr.scheme to max; test the column-only backfill ([9d731ff](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/9d731ffd8811e1b5ebae56fa32e777b667cfa332))


### Documentation

* **spec:** finding reach and PAIN levels, the base other methods build on ([8cfbcc7](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/8cfbcc711677d6c267b8bc3db7c2eab0dba72400))

## 0.1.0 (2026-10-20)


### Features

* **fedramp_20x_vdr:** the coverage snapshot collector ([f99bd99](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/f99bd998aa15bc49f506eb1dbed41c7894ca2e59))
* **fedramp_20x_vdr:** the coverage snapshot collector ([31fce73](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/31fce7373c3f99e06e5c7aa64083ac092605fd54))
* migration, seed schema fix, ci record pin, tests green, spec statuses ([01f7f4c](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/01f7f4c069badddd22222489346e665077259cc3))
* scaffold the plugin with the evaluation and timeframe models, two edges and the timeframe seed ([ce05cac](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/ce05cac71d44f9523aeb8621e35e1ade95cb336b))
* scaffold, evaluation and timeframe models, two edges, timeframe seed ([7792d3c](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/7792d3cd2a5f8e4613e5d15dcd05aba2479a9ea1))
* the VDR-max collector ([7d418a0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/7d418a0ef6e733c4e57dcaaa391a900789adb026))
* the VDR-max collector ([7d6d965](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/7d6d96522b2fa8e68a49b4e7c188436de6e38ea6))


### Bug Fixes

* **collector:** reconnect an edge-less evaluation; pin and document the overwrite window ([2127e50](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/2127e50d6f640518242f34cff279a5010f7cefc7))
* **collector:** stop when the evaluation reads disagree ([cf5bb1d](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/cf5bb1dd1a1a7e52372e844710989318b7da426d))
* **fedramp_20x_vdr:** find the ci record from the tests directory, not the models package ([cd2a605](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/cd2a605e08a09f3a9b41be76eb1329da040a795d))


### Documentation

* **spec:** a timestamp alone does not complete an evaluation ([55a0f4d](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/55a0f4d0380d8b7710bfa8e308342eed44290120))
* **spec:** FedRAMP 20x VDR plugin specification v0 ([9c325b0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/9c325b05a15b15aca0dd72d613e53dacedefbcc5))
* **spec:** FedRAMP 20x VDR plugin specification v0 ([3646ac9](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/3646ac9ecf0a88c49a01e416c9c49fbe3c59c1e0))
* **spec:** keep partly evaluated findings in the deadline searches ([d6401d5](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/d6401d5710dd2928736121d9e29a5b04d7c48210))
* **spec:** make the incident guarantee a ship condition; align PAIN and collector DoD ([4ef8419](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/4ef841915aa21fde715ba1b330c7c392870a6ca1))
* **spec:** raw factor fields are inputs; refuse a stored PAIN in v0 ([504c61c](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/504c61c3e33f3ac3b990a716d16ddff4e5b3820f))
* **spec:** relevance of evidence is part of what makes a factor count ([1785802](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/17858028f03c999260b57bed094f13a12ba894d3))
* **spec:** the coverage snapshot collector, a subclass of compliance_core's SearchSnapshotCollector ([96e234d](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/96e234de9e6292c3b6293ec60b246a2c31be8e55))
* **spec:** tie evidence to the finding, refuse PAIN edges until bases exist ([681b44d](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/681b44d881b28f8040179b734c61d33bb98903a8))
* **spec:** unsupported factors read as null; one deadline anchor ([9ab96a0](https://github.com/unified-systems-com/fedramp-20x-vdr-tap/commit/9ab96a018620f0c1f7f14c77c806bbc6ab3078c4))
