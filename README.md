# Post-Quantum Cryptography for Connected and Autonomous Systems on Defense Platforms: A Secure OTA Architecture Based on HQC-128, ML-DSA-44, and AES-256-GCM

> **3rd Place** — National Quantum and Deep Tech Entrepreneurship Competition 2025  
> (The Venture Vibe + UNESCO, Istanbul Feriye Palace)  
> Solo student researcher · Advisor: Durgun Duran

---

## The Problem

Modern vehicles receive software updates over the internet (OTA), communicate with road infrastructure (V2X), and run dozens of Electronic Control Units (ECUs) that process safety-critical data. All of this relies on classical cryptography — RSA, ECDSA, ECDH — which **Shor's algorithm running on a sufficiently powerful quantum computer can break in polynomial time**.

Vehicles manufactured today will still be on the road in 2035–2040. That is the quantum threat window.

**This project investigates what happens when post-quantum cryptographic primitives are applied to automotive security scenarios.**

---

## Implemented Scope

The repository contains separate research prototypes rather than one integrated
vehicle-security stack:

| Component | Implemented behavior | Scope limit |
|-----------|----------------------|-------------|
| OTA update demo | C11, PQClean HQC-128 and ML-DSA-44, OpenSSL HKDF/AES-GCM/SHA-256, ordered package checks, file-backed demo installation | Same-process roles over a local Unix-domain socket; no UDS, ISO-TP, CAN-FD, physical ECU, or hardware trust anchor |
| Fail-safe car demo | Separate HQC/AES-GCM example and a simple ECU state transition based on a demo token and CRC-32 | Not integrated with the OTA demo; not a production authentication or vehicle-bus implementation |
| Telemetry analysis | Synthetic data, exploratory Isolation Forest scripts, visual attack scenarios, and a separate held-out synthetic evaluation script | No live OTA telemetry, physical-vehicle data, or demonstrated real-world attack-detection performance |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    SERVER SIDE                      │
│                                                             │
│   ML-DSA-44 keypair          HQC-128 keypair                │
│   Sign package ────────┐     Encapsulate session key ──┐   │
└────────────────────────┼────────────────────────────────┼───┘
                         │  Local Unix-domain socket       │
┌────────────────────────┼────────────────────────────────┼───┐
│                    VEHICLE ECU SIDE                      │   │
│                                                          │   │
│   Verify signature ◄───┘     Decapsulate session key ◄──┘   │
│   Accept / Reject                                           │
│         │                                                   │
│   File-backed demo ECU state                               │
└─────────────────────────────────────────────────────────────┘
```

The diagram describes the OTA software demo only. The separate telemetry and
fail-safe examples are not connected to this OTA message path.

---

## Repository Structure

```
HQC_BadPK_Test/
│
├── experiments/
│   ├── badpk.c              # Mock KEM: BadPK failure behavior (educational)
│   └── badpk_real.c         # Real HQC-128: IND-CCA2 BadPK rejection test
│
├── demo/
│   ├── failsafe_car/
│   │   ├── main_demo.c              # HQC-128 KEM + AES-GCM end-to-end demo
│   │   ├── aes_gcm.{c,h}            # AES-256-GCM payload encryption (OpenSSL EVP)
│   │   ├── failsafe_ecu.{c,h}       # ECU state machine with failsafe trigger
│   │   ├── packet_format.{c,h}      # Secure packet with CRC-32 integrity
│   │   ├── generate_telemetry.py    # Seeded synthetic telemetry (10000 samples)
│   │   ├── anomaly_model.py         # Single-feature exploratory analysis
│   │   ├── anomaly_plot_final.py    # Four-feature exploratory analysis
│   │   ├── evaluate_attack_detection.py # Held-out synthetic scenarios and metrics
│   │   ├── attacks/
│   │   │   ├── attack_fdia.py       # False Data Injection Attack
│   │   │   ├── attack_replay.py     # Replay Attack
│   │   │   ├── attack_spoofing.py   # GPS/Sensor Spoofing
│   │   │   ├── event_engine.py      # Attack event logging
│   │   │   ├── secure_layer.py      # Rule-based event annotator for plots
│   │   │   └── timeline_*.py        # Per-attack timeline visualizations
│   │   └── tests_a1/                # Unit tests (CRC, keypair, cipher, failsafe)
│   │
│   └── ota_update/
│       ├── ota_demo.c               # C11 OTA package generation and verification
│       └── ota_protocol_tests.c     # OTA negative and local transport tests
│
├── support/
│   └── randombytes.{c,h}    # Cryptographically secure RNG wrapper
│
├── scripts/
│   └── parse_logs.py        # Log parser for test output comparison
│
├── vendor/
│   └── pqclean/             # PQClean reference implementations (submodule)
│
├── docs/work_package_flow.md # WP dependency graph and artifact contract
└── Makefile                 # Build targets: mock | real | demo | ota | ota-test
```

---

## Cryptographic Primitives

### HQC-128 (Hamming Quasi-Cyclic)
- **Type:** Code-based Key Encapsulation Mechanism (KEM)
- **Security:** IND-CCA2, NIST Level 1 (128-bit post-quantum)
- **Key sizes:** PK = 2249 B · SK = 2305 B · CT = 4433 B · SS = 64 B
- **Source:** PQClean reference implementation

### ML-DSA-44 (Module Lattice Digital Signature)
- **Type:** Lattice-based digital signature (CRYSTALS-Dilithium)
- **Security:** NIST FIPS 204, Level 2 (128-bit post-quantum)
- **Key sizes:** PK = 1312 B · SK = 2560 B · Sig = 2420 B
- **Source:** PQClean reference implementation

### AES-256-GCM
- **Type:** Authenticated encryption
- **Usage:** Payload encryption after KEM key exchange
- **Source:** OpenSSL EVP API

---

## Attack Scenarios & Results

### 1. BadPK — Corrupted Public Key

A single bit is flipped in the public key before encapsulation.

| Mode | Result |
|------|--------|
| Mock KEM | `badpk match = NO` |
| HQC-128 | `dec(badpk) fail` |

```
PK=2249 SK=2305 CT=4433 SS=64
enc: 18 C5 B7 D8 E1 D4 86 96
dec: 18 C5 B7 D8 E1 D4 86 96
baseline match = YES
dec(badpk) fail
```

---

### 2. OTA Protocol Test Coverage

Run `make ota-test` to execute separate package-protocol and local-transport
suites. Package cases cover nominal installation, wrong trust anchor, invalid
signature, ECU/model mismatch, nonce replay, rollback version, invalid GCM tag,
firmware digest mismatch, signature length, and fixed-size serialization.
Transport cases cover 64-byte application chunks over the Unix socket, an
incomplete transfer, out-of-order chunks, preservation of installed state on
abort, and starting a fresh session after an aborted transfer. These are
software-prototype tests; they do not test UDS, ISO-TP, CAN-FD, physical flash,
automatic retransmission, or power-loss recovery.

---

### 3. Synthetic Sensor-Level Scenarios

The attack scripts create hand-defined transformations of synthetic telemetry.
Their plotted markers indicate injected samples or rule-based event annotations;
they are not, by themselves, model detections.

#### False Data Injection Attack (FDIA)
Speed signal corrupted by 35% reduction + bias offset in a 400-sample window.

![FDIA Attack](demo/failsafe_car/data/fdia_attack_fixed.png)

#### Replay Attack
A past 300-sample segment replayed at a later position.

![Replay Attack](demo/failsafe_car/data/replay_attack_fixed.png)

#### Spoofing Attack
Speed signal replaced with a constant fake value (55 km/h).

![Spoofing Attack](demo/failsafe_car/data/spoof_attack_fixed.png)

#### Exploratory anomaly screening

The repository contains two exploratory Isolation Forest scripts: one uses
smoothed speed, and another uses speed, RPM, throttle, and brake. Both legacy
scripts fit and score on the same CSV. The separate
`evaluate_attack_detection.py` script uses a chronological normal-data split,
generates held-out replay, spoofing, and FDIA variants, and compares Isolation
Forest with a robust median/MAD baseline. Results describe a synthetic
experiment only and do not establish physical-vehicle performance.

The current seeded run uses 7,996 normal training samples and 1,999 held-out
normal samples. Each attack scenario is evaluated on a paired held-out set
containing 1,999 normal and 1,999 transformed records. The latest per-scenario
confusion counts and metrics are saved to
`demo/failsafe_car/data/attack_detection_evaluation.csv`. Replay recall is low
because the feature set does not include sequence or freshness information;
this is a measured limitation of this synthetic experiment.

![Anomaly Detection](demo/failsafe_car/data/vehicle_telemetry_anomaly_final.png)

#### Combined Attack Timeline

![All Attacks Timeline](demo/failsafe_car/data/timeline_ALL_attacks.png)

---

## Build & Run

### Requirements

- clang or gcc
- OpenSSL (`brew install openssl` on macOS)
- Python 3.9+ with `numpy`, `pandas`, `scikit-learn`, `matplotlib`

### Clone

```bash
git clone --recurse-submodules https://github.com/19saye/HQC_BadPK_Test.git
cd HQC_BadPK_Test
```

### Build

```bash
make real      # HQC-128 BadPK test
make ota       # ML-DSA-44 OTA firmware signing demo
make ota-test  # Separate OTA protocol and local transport test suites
make clean     # Remove compiled binaries
```

### Run

```bash
# HQC-128 BadPK
./badpk_real

# OTA Firmware Signing
./demo/ota_update/ota_demo

# Generate telemetry data
make telemetry-generate

# Held-out synthetic attack evaluation (Isolation Forest vs. MAD baseline)
make telemetry-evaluate

# Exploratory plots
python3 demo/failsafe_car/anomaly_plot_final.py

# Attack simulations
python3 demo/failsafe_car/attacks/attack_fdia.py
python3 demo/failsafe_car/attacks/attack_replay.py
python3 demo/failsafe_car/attacks/attack_spoofing.py
```

---

## Summary Table

| Scenario | Classical Crypto | This Project (PQC) |
|----------|-----------------|-------------------|
| BadPK injection | Implementation-dependent | Correctly rejected (IND-CCA2) |
| OTA firmware tamper | RSA/ECDSA broken by Shor | ML-DSA-44 quantum-resistant |
| Sensor FDIA | Not evaluated here | Synthetic visualization and held-out exploratory evaluation |
| Replay attack | Not evaluated here | Synthetic scenario; sequence-aware replay detection is not implemented |

---

## Motivation

Vehicles produced today will operate until 2035–2040. Classical cryptographic algorithms (RSA-2048, ECDSA-256) are expected to be broken by quantum computers within that timeframe. The automotive industry is governed by **ISO 21434** (cybersecurity) and **UNECE WP.29** (OTA security), both of which acknowledge the quantum threat but do not yet mandate post-quantum algorithms.

The standards listed in this repository provide background context. This prototype is not a standards-conformance implementation, vehicle certification, or deployment on physical ECU hardware.

---

## Tools & Libraries

| Tool | Purpose |
|------|---------|
| [PQClean](https://github.com/PQClean/PQClean) | Reference PQC implementations (HQC-128, ML-DSA-44) |
| OpenSSL EVP | AES-256-GCM authenticated encryption |
| scikit-learn | Isolation Forest anomaly detection |
| NumPy / pandas | Telemetry data generation and processing |
| matplotlib | Attack and anomaly visualizations |
| clang / C11 | Core cryptographic layer |

---

## License

MIT — see [LICENSE](LICENSE)

---

> This repository is an independent academic study.  
> All implementations use reference code from PQClean. Not for production use.
