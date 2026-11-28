# Work-package flow and artifact contract

This document records the dependency structure and evidence status used for
the thesis. WP4 measurements remain pending until a benchmark run is captured.
WP5 results are synthetic and exploratory; they are not OTA security evidence.

```mermaid
flowchart LR
    WP1[WP1: requirements and threat profile]
    WP2[WP2: protocol and package specification]
    WP3[WP3: C OTA prototype and nominal protocol tests]
    WP4[WP4: cryptographic timing and size measurements]
    WP5[WP5: synthetic telemetry and held-out attack screening]
    WP6[WP6: evidence-bounded feasibility synthesis]

    WP1 --> WP2
    WP1 --> WP5
    WP2 --> WP3
    WP3 --> WP4
    WP3 --> WP5
    WP4 --> WP6
    WP5 --> WP6
```

| Package | Required input | Output artifact | Current evidence status |
|---|---|---|---|
| WP1 | Project scope and vehicle-update threat assumptions | Requirements and threat-profile document | Must be maintained as a thesis artifact |
| WP2 | WP1 requirements | Protocol manifest, signed-byte definition, and verification-order specification | Implemented in part by the OTA source and thesis protocol section |
| WP3 | WP2 specification | C11 OTA executable, source revision, and OTA protocol test output | Nominal flow and negative protocol test harness are present; local-socket transport only |
| WP4 | Fixed WP3 source revision and measurement procedure | Raw timing samples, package-size table, and summary report | Pending until captured for the identified source revision |
| WP5 | Synthetic telemetry CSV, fixed split/scenario seed, and evaluation script | Per-scenario metrics CSV and plots | Exploratory synthetic evaluation; no physical-vehicle data |
| WP6 | WP4 report and WP5 report | Feasibility discussion with explicit scope and limitations | Must not claim more than the recorded evidence supports |

## Artifact identification

Each submitted artifact should be identified using the following fields:

```text
artifact_id: WP<package>-<short-name>-v<major>.<minor>.<patch>
source_revision: <Git commit hash, or an explicit archive checksum>
inputs: <artifact IDs and data-file checksums>
reproduction_command: <exact command>
status: implemented | nominally-demonstrated | expected-only | exploratory | pending
evidence: <log, CSV, test output, or figure path>
```

For example, a WP5 metrics table is not reproducible from a plot alone. Its
record should identify the telemetry CSV checksum, the evaluation script
revision, the fixed random seed, the chronological split rule, and the output
CSV. A WP4 result must identify the exact OTA source revision and the captured
raw measurements. A planned or unexecuted activity must retain the
`pending` or `expected-only` status.
