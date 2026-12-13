# Post-Quantum Cryptography for Connected and Autonomous Systems on Defense Platforms: A Secure OTA Architecture Based on HQC-128, ML-DSA-44, and AES-256-GCM
 
> Code and data of the BMH481 graduation thesis of Rabiya KÖMÜR, Department of Computer Engineering, Yozgat Bozok University.  
> Thesis supervisor: Prof. Dr. Mehmet Bakır · Mentor: Assoc. Prof. Dr. Durgun Duran  
> **3rd Place** — National Quantum and Deep Tech Entrepreneurship Competition 2025 (The Venture Vibe + UNESCO, Istanbul Feriye Palace)  
> Paper accepted and presented at the 12th Defense Technologies Congress (SAVTEK 2026)
 
**Thesis version:** the state reported in the thesis is the tag [`thesis-v1`](https://github.com/19saye/quantum-safe-vehicle-security/tree/thesis-v1)
([download as zip](https://github.com/19saye/quantum-safe-vehicle-security/archive/refs/tags/thesis-v1.zip)).
 
---
 
## The Problem
 
Modern vehicles receive software updates over the air (OTA), communicate with road infrastructure (V2X), and run dozens of Electronic Control Units (ECUs) that process safety-critical data. All of this relies on classical public-key cryptography — RSA, ECDSA, ECDH — which **Shor's algorithm on a sufficiently large quantum computer could break in polynomial time**.
 
Vehicles and defense platforms built today remain in service for decades. An update package recorded today could be decrypted later ("harvest now, decrypt later"), so the threat applies to firmware as well as to communications.
 
**This project builds and tests an OTA update protocol in which HQC-128 establishes the session key, HKDF-SHA-256 binds it to the request and the manifest, AES-256-GCM encrypts the firmware, and ML-DSA-44 signs the whole package.**
 
---
 
## Reproducing the Thesis Results
 
```bash
git clone https://github.com/19saye/quantum-safe-vehicle-security.git
cd quantum-safe-vehicle-security
git checkout thesis-v1
git submodule update --init vendor/pqclean   # PQClean commit 2cc6471
make ota-test             # 16 functional checks (Table 5.2)
make ota-bench            # per-primitive timing (Table 5.4)
make telemetry-evaluate   # per-attack confusion counts (Table 5.5)
make telemetry-extended   # ROC-AUC, PR-AUC, seeds, contamination (Table 5.6)
```
 
| Thesis result | Command | Recorded file |
|---|---|---|
| 16 checks, 100/100 repeated runs (Table 5.2) | `make ota-test` | `demo/ota_update/ota_test_results.txt` |
| Bytes per session (Table 5.3) | from the wire-format constants | `research_evidence/ota_2026-11-22/ota_package_sizes.csv` |
| Per-primitive timing, n = 1,000 (Table 5.4) | `make ota-bench` | `demo/ota_update/primitive_timing.csv` |
| End-to-end runtime, 30 runs (Fig. 5.5) | see folder README | `research_evidence/ota_2026-11-22/` |
| Per-attack metrics (Table 5.5) | `make telemetry-evaluate` | `demo/failsafe_car/data/attack_detection_evaluation.csv` |
| Threshold-independent metrics (Table 5.6) | `make telemetry-extended` | `analysis/results/` |
 
All measurements were taken on one machine (MacBook Air, Apple M3). Exact compiler, OpenSSL, Python and library versions are in [`docs/environment.txt`](docs/environment.txt).
 
**Known limitations** (stated in the thesis): the ECU request is not authenticated, installation is not atomic under power loss, the HQC implementation is the round-4 version that precedes the 2025 specification, and no measurement on ECU-class hardware or a real vehicle bus was made.
 
---
 
## Implemented Scope
 
The repository contains separate research prototypes rather than one integrated
vehicle-security stack:
 
| Component | Implemented behavior | Scope limit |
|-----------|----------------------|-------------|
| OTA update demo | C11, PQClean HQC-128 and ML-DSA-44, OpenSSL HKDF/AES-GCM/SHA-256, ordered package checks, file-backed demo installation | Server and ECU roles over a local Unix-domain socket; no UDS, ISO-TP, CAN FD, physical ECU, or hardware trust anchor |
| Fail-safe car demo | Separate HQC/AES-GCM example and a simple ECU state transition based on a demo token and CRC-32 | Not integrated with the OTA demo; not a production authentication or vehicle-bus implementation |
| Telemetry analysis | Synthetic data, exploratory Isolation Forest scripts, visual attack scenarios, and a separate held-out synthetic evaluation | No live OTA telemetry, physical-vehicle data, or demonstrated real-world attack-detection performance |
 
---
 
## Architecture
 
```
┌─────────────────────────────────────────────────────────────┐
│                         SERVER SIDE                         │
│                                                             │
│   ML-DSA-44 keypair          HQC-128 encapsulation          │
│   Sign package ────────┐     HKDF + AES-256-GCM ───────┐    │
└────────────────────────┼───────────────────────────────┼────┘
                         │  Local Unix-domain socket     │
┌────────────────────────┼───────────────────────────────┼────┐
│                      VEHICLE ECU SIDE                  │    │
│                                                        │    │
│   1. Verify signature ◄┘     3. Decapsulate + HKDF ◄───┘    │
│   2. Target, nonce, version  4. GCM tag + SHA-256 digest    │
│   Accept / Reject                                           │
│         │                                                   │
│   File-backed demo ECU state                                │
└─────────────────────────────────────────────────────────────┘
```
 
The diagram describes the OTA software demo only. The separate telemetry and
fail-safe examples are not connected to this OTA message path.
 
---
 
## Repository Structure
 
```
quantum-safe-vehicle-security/
│
├── demo/
│   ├── ota_update/
│   │   ├── ota_demo.c               # C11 OTA package generation and verification
│   │   ├── ota_protocol_tests.c     # 16 protocol (P) and transport (T) checks
│   │   ├── bench_primitives.c       # Isolated per-primitive timing
│   │   ├── ota_test_results.txt     # Recorded test log (100/100 runs)
│   │   └── primitive_timing.csv     # Recorded timing (n = 1,000)
│   │
│   └── failsafe_car/
│       ├── generate_telemetry.py    # Seeded synthetic telemetry (10,000 records)
│       ├── evaluate_attack_detection.py # Held-out scenarios, IF vs. MAD baseline
│       ├── data/                    # Telemetry CSV, evaluation results, figures
│       ├── attacks/                 # Replay, spoofing and FDIA transformations, plots
│       ├── main_demo.c, aes_gcm.{c,h}, failsafe_ecu.{c,h}, packet_format.{c,h}
│       └── tests_a1/                # Unit tests of the fail-safe demo
│
├── analysis/
│   ├── telemetry_extended.py        # ROC-AUC, PR-AUC, 20 seeds, contamination sweep
│   └── results/                     # Recorded outputs
│
├── research_evidence/ota_2026-11-22/ # End-to-end runtime and package sizes
├── experiments/                     # BadPK tests (mock KEM and real HQC-128)
├── docs/
│   ├── environment.txt              # Exact tool and library versions
│   └── work_package_flow.md         # Work-package dependency graph and artifact contract
├── scripts/run_ota_tests.sh         # Runs the test suite in a fresh temporary directory
├── support/randombytes.{c,h}        # Cryptographically secure RNG wrapper
├── vendor/pqclean/                  # PQClean (submodule, commit 2cc6471)
└── Makefile
```
 
---
 
## Cryptographic Primitives
 
### HQC-128 (Hamming Quasi-Cyclic)
- **Type:** Code-based Key Encapsulation Mechanism (KEM)
- **Security:** IND-CCA2, NIST security category 1
- **Sizes:** PK = 2249 B · SK = 2305 B · CT = 4433 B · SS = 64 B
- **Source:** PQClean clean implementation (round-4 version)
 
### ML-DSA-44 (Module-Lattice-Based Digital Signature)
- **Type:** Lattice-based digital signature (FIPS 204)
- **Security:** NIST security category 2
- **Sizes:** PK = 1312 B · SK = 2560 B · Sig = 2420 B
- **Source:** PQClean clean implementation
 
### AES-256-GCM with HKDF-SHA-256
- **Type:** Authenticated encryption; key derived from the HQC shared secret, the request nonce and the manifest
- **Source:** OpenSSL EVP API
 
---
 
## Test and Attack Scenarios
 
### 1. OTA Protocol Test Coverage
 
`make ota-test` runs separate package-protocol and local-transport suites.
Package cases cover nominal installation, wrong trust anchor, invalid
signature, ECU/model mismatch, nonce replay, rollback version, invalid GCM tag,
firmware digest mismatch, signature length, and fixed-size serialization.
Transport cases cover 64-byte application chunks over the Unix socket, an
incomplete transfer, out-of-order chunks, preservation of installed state on
abort, and starting a fresh session after an aborted transfer. These are
software-prototype tests; they do not test UDS, ISO-TP, CAN FD, physical flash,
automatic retransmission, or power-loss recovery.
 
### 2. BadPK — Corrupted Public Key
 
A single bit is flipped in the public key before encapsulation.
 
| Mode | Result |
|------|--------|
| Mock KEM | `badpk match = NO` |
| HQC-128 | `dec(badpk) fail` |
 
### 3. Synthetic Sensor-Level Scenarios
 
The attack scripts create hand-defined transformations of synthetic telemetry.
Their plotted markers indicate injected samples or rule-based event annotations;
they are not, by themselves, model detections.
 
#### False Data Injection Attack (FDIA)
![FDIA Attack](demo/failsafe_car/data/fdia_attack_fixed.png)
 
#### Replay Attack
![Replay Attack](demo/failsafe_car/data/replay_attack_fixed.png)
 
#### Spoofing Attack
![Spoofing Attack](demo/failsafe_car/data/spoof_attack_fixed.png)
 
#### Held-out evaluation
 
`evaluate_attack_detection.py` uses a chronological normal-data split
(7,996 training and 1,999 held-out normal records), generates held-out replay,
spoofing and FDIA variants (1,999 records each), and compares Isolation Forest
with a robust median/MAD baseline. Isolation Forest separates spoofing and FDIA
from normal data (ROC-AUC 0.93 and 0.85); replay is not detectable with the
chosen features because they carry no sequence or freshness information.
Results describe a synthetic experiment only and do not establish
physical-vehicle performance.
 
---
 
## Build Requirements
 
- clang or gcc
- OpenSSL 3 or later (`brew install openssl` on macOS)
- Python 3.9+ with `numpy`, `pandas`, `scikit-learn`, `matplotlib`
- Versions used for the thesis: [`docs/environment.txt`](docs/environment.txt)
 
```bash
make ota                  # OTA demo
make ota-test             # OTA protocol and transport test suites
make ota-bench            # per-primitive timing
make real                 # HQC-128 BadPK test
make telemetry-generate   # regenerate synthetic telemetry (seed 42)
make telemetry-evaluate   # held-out evaluation
make telemetry-extended   # extended evaluation
make clean                # remove compiled binaries
```
 
---
 
## Context
 
Classical public-key algorithms (RSA-2048, ECDSA-256) are expected to become breakable once a cryptographically relevant quantum computer exists, which may happen within the service life of vehicles and defense platforms built today. Automotive cybersecurity and software-update requirements (ISO/SAE 21434, UN Regulations No. 155 and No. 156) do not yet mandate post-quantum algorithms.
 
This prototype is not a standards-conformance implementation, vehicle certification, or deployment on physical ECU hardware.
 
---
 
## License
 
MIT — see [LICENSE](LICENSE)
 
> This repository is an independent academic study.  
> All post-quantum implementations use reference code from PQClean. Not for production use.
 
