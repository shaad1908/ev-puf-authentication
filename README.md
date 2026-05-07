# EV Charging Security Framework: Post-Quantum & PUF-Rooted Authentication

This repository contains the simulation and implementation code for the M.Tech CSE final year project: **"Post-Quantum Secure Metering and Authentication Framework for EV Charging Systems using PUF-Based Hardware Root-of-Trust."**

## Project Overview

The primary objective is to design a robust, cyber-physical security framework for Electric Vehicle (EV) charging ecosystems. The system integrates hardware-intrinsic security with advanced cryptographic protocols to ensure mutually authenticated communication and tamper-proof energy billing.

### Key Components
1. **Physical Unclonable Functions (PUF):** Acts as a low-cost Hardware Root-of-Trust for the EV and EVSE, deriving unique cryptographic identities from unavoidable manufacturing variations in SRAM chips.
2. **Post-Quantum Cryptography (PQC):** Integrates ML-KEM for Key Encapsulation (KEM) and ML-DSA for Digital Signatures, securing the framework against future quantum computing attacks (Shor's Algorithm).
3. **Secure Energy Metering:** Prevents energy theft and ensures verifiable billing constraints based on trusted hardware modules.
4. **Load Modification Attack Detection:** Employs randomized sampling to detect malicious anomalies (e.g., bypassing meters or spoofing usage) during charging sessions.

---

## Project Status

### Phase 1: Hardware-Assisted Pre-Processing & Validation (Completed)
- ✅ Implemented SRAM-based PUF validation on Arduino/ATmega328P.
- ✅ Designed secure energy metering components using STM32.
- ✅ Deployed load modification attack detection using randomized sampling.
- **Hardware Results Target:** PUF Reliability (~95.94%), BER (~4%), Successful attack detection.

### Phase 2: System Simulation & PQC Integration (Completed)
Successfully built a Python-based end-to-end simulation environment demonstrating standard network protocols integrated with Hardware Root-of-Trust and Post-Quantum cryptographic primitives.
- ✅ **Fuzzy Extractor Integration:** Bridged the ~5% PUF noise using BCH Error Correction to derive a stable 256-bit symmetric sequence.
- ✅ **PQC Wrapper Module:** Implemented `liboqs-python` wrappers for ML-KEM and ML-DSA with deterministic PUF-based seeding.
- ✅ **Client-Server Authentication:** Implemented EV-EVSE-Backend REST communication for enrollment and mutual authentication.
- ✅ **Secure Metering & Tamper Detection:** Deployed quantum-signed energy metering and anomaly detection for physical load modifications.
- ✅ **Performance Evaluation:** Automated benchmarking for latency, communication overhead, and detection accuracy.

### Phase 3: System Integration & Profiling (Completed)
Synchronized the Hardware Root-of-Trust and Post-Quantum cryptographic modules into a cohesive end-to-end pipeline.
- ✅ **Integration Pipeline:** Developed `integration_pipeline.py` to seamlessly link PUF extraction, KEM encapsulation, and signature generation.
- ✅ **Power Profiling:** Implemented `power_profiler.py` to continuously monitor memory usage and execution time.
- ✅ **Stress Testing:** Evaluated backend scalability under high concurrent EV requests using asynchronous operations (`stress_test.py`).

### Phase 4: Examiner Security Dashboard (Completed)
Developed a professional-grade "Grid Operator Security Dashboard" to visualize the security protocols in real-time.
- ✅ **Real-Time Web Interface:** Built with Flask, Bootstrap 5, Socket.io, and Chart.js.
- ✅ **Dynamic Visualizations:** Features a responsive three-panel layout to display network status, live cryptographic terminal logs, and live load profile metrics.
- ✅ **Tamper Alerts:** Automatically updates to show defensive countermeasures when load modification attacks are detected.

---

## Repository Structure & Modules

### 1. PUF Emulator (`puf_emulator.py`)
A simulated SRAM PUF modeling device-specific silicon variations across power-up cycles without physical hardware overhead.

**Configuration:**
- PUF Size: 1024-bit
- Devices Simulated: 100
- Power Cycles: 50
- Hardware Bias: 60% '1's
- Environmental Noise: 5%

**Key Demonstrated Metrics:**
- **Uniformity:** ~60.35% (Ratio of 1s to 0s for a single device under bias)
- **Uniqueness:** ~48.35% (Inter-device Hamming Distance; Ideal is 50%)
- **Bit Error Rate (BER):** ~4.93% (Shows realistic environmental noise across reads)
- **Reliability:** ~95.07% (Intra-device consistency)
*(Generates analytical graphics in `visualisations/`: `puf_stability_map.png` and `puf_hd_distributions.png`)*

### 2. Fuzzy Extractor (`fuzzy_extractor.py`)
Bridges the ~5% PUF noise (BER) using BCH error correction codes to reliably derive a stable 256-bit symmetric key from the noisy 1024-bit PUF output.
*(Includes `test_extractor.py` for testing key recovery under simulated environmental noise.)*

### 3. PQC Integration (`pqc_manager.py`)
Utilizes `liboqs-python` to implement NIST-standardized Post-Quantum Cryptography algorithms:
- **ML-KEM-512**: For secure key encapsulation.
- **ML-DSA-44**: For digital signatures.
Provides deterministic key generation seeded by the stable PUF key using a custom SHAKE-256 DRBG callback.
*(Includes `test_pqc.py` to test cryptographic operations and deterministic seeding.)*

### 4. Client-Server Authentication Simulation (`ev_client.py`, `backend_server.py`)
Flask-based backend and client script simulating the enrollment and mutual authentication phases over REST APIs using the integrated PUF and PQC modules.

### 5. Secure Metering & Anomaly Detection (`metering_module.py`)
Simulates an EV charging metering module that generates quantum-signed usage data. The backend verifies data authenticity and employs anomaly detection mechanisms to identify abrupt power fluctuations characteristic of physical load modification/tampering attacks.
*(Includes `test_metering.py` for testing anomaly triggers.)*

### 6. Performance Evaluation Suite (`performance_evaluator.py`)
Automated, comprehensive benchmarking suite to evaluate the framework's performance, producing publication-ready academic visualizations for:
- **PQC Latency & Protocol Breakdown**: Execution times for KeyGen, Encaps, Decaps, Sign, Verify, and total authentication flow.
- **Communication & Energy Overhead**: Comparison against classical methods (ECC/RSA) regarding bandwidth and estimated Joules.
- **Backend Scalability**: Server response times under concurrent EV connection loads.
- **Tamper Detection & Metering**: True Positive Rate vs. False Positive Rate over noise levels, and load measurement accuracy.
- **Hardware Metrics**: PUF resilience against environmental noise and PQC security level tradeoffs (Level 1, 3, 5).
*(Generates an extensive suite of plots in `visualisations/`: `latency_evaluation.png`, `communication_overhead.png`, `tamper_detection_eval.png`, `protocol_breakdown.png`, `energy_overhead.png`, `backend_scalability.png`, `metering_accuracy.png`, `puf_resilience.png`, and `pqc_level_tradeoffs.png`)*

### 7. System Integration & Profiling (`integration_pipeline.py`, `power_profiler.py`, `stress_test.py`)
Synchronizes all security primitives into a cohesive authentication flow. Includes tools for profiling computational constraints and validating backend server scalability via asynchronous concurrent requests.

### 8. Examiner Security Dashboard (`app.py`, `templates/`, `static/`)
A real-time, professional-grade "Grid Operator Security Dashboard" built with Flask, Bootstrap 5, Socket.io, and Chart.js. Visualizes backend PQC and PUF authentication processes, network status, live cryptographic operations, and dynamic load modification alerts.

---

## Implementation Environment
- **Language:** Python 3.x
- **Baseline Libraries:** `numpy`, `matplotlib` (For PUF generation & metrics visualization)
- **Future Capabilities:** Error Correction Codes (ECC), PQC wrappers (e.g., Open Quantum Safe `liboqs-python`).
