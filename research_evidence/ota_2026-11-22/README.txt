OTA evidence collected from the actual C prototype source.

Build source: /Users/macbookm3air/QPHSTR/quantum-safe-vehicle-security/demo/ota_update/ota_demo.c
Algorithms: PQClean HQC-128 and ML-DSA-44 clean implementations; OpenSSL for HKDF, AES-GCM, SHA-256, and randomness.
Platform: macOS-26.5.2-arm64-arm-64bit / arm64.

Runtime experiment: one unmeasured initial provisioning run, then 30 sequential update processes against the same isolated temporary state directory. Each measured sample is wall-clock process runtime from launch through package generation/transfer, four verification stages, installation file write, and version-state update. Results are in ota_runtime_ms.csv and raw output is in ota_terminal_log.txt.
Observed median: 7.210 ms; IQR 7.097–7.383 ms; min 6.946 ms; max 8.052 ms. All 30 reported ACCEPT.

Limitations: this measures a local software demo, not an ECU, vehicle bus, or network. The firmware is a 64-byte deterministic test pattern. Runtime includes process and local file I/O; it is not a per-primitive cryptographic benchmark. The package composition is calculated from the code constants and HQC/ML-DSA API sizes; it is not a captured network packet.
