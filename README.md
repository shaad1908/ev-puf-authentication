# EV Charging Security Framework: Post-Quantum & PUF-Rooted Authentication

This repository contains the simulation and implementation code for the M.Tech CSE final year project: **"Post-Quantum Secure Metering and Authentication Framework for EV Charging Systems using PUF-Based Hardware Root-of-Trust."**

## Project Overview

The primary objective is to design a robust, cyber-physical security framework for Electric Vehicle (EV) charging ecosystems. The system integrates hardware-intrinsic security with advanced cryptographic protocols to ensure mutually authenticated communication and tamper-proof energy billing.

### Key Components
1. **Physical Unclonable Functions (PUF):** Acts as a low-cost Hardware Root-of-Trust for the EV and EVSE, deriving unique cryptographic identities from unavoidable manufacturing variations in SRAM chips.
2. **Post-Quantum Cryptography (PQC):** Integrates Kyber for Key Encapsulation (KEM) and Dilithium for Digital Signatures, securing the framework against future quantum computing attacks (Shor's Algorithm).
3. **Secure Energy Metering:** Prevents energy theft and ensures verifiable billing constraints based on trusted hardware modules.
4. **Load Modification Attack Detection:** Employs randomized sampling to detect malicious anomalies (e.g., bypassing meters or spoofing usage) during charging sessions.

---

## Project Status

### Phase 1: Hardware-Assisted Pre-Processing & Validation (Completed)
- ✅ Implemented SRAM-based PUF validation on Arduino/ATmega328P.
- ✅ Designed secure energy metering components using STM32.
- ✅ Deployed load modification attack detection using randomized sampling.
- **Hardware Results Target:** PUF Reliability (~95.94%), BER (~4%), Successful attack detection.

### Phase 2: System Simulation & PQC Integration (Current Work)
Focusing on a Python-based end-to-end simulation environment demonstrating standard network protocols integrated with Hardware Root-of-Trust and Post-Quantum cryptographic primitives.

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
*(Generates analytical graphics: `puf_stability_map.png` and `puf_hd_distributions.png`)*

### Future Development Milestones

- [ ] **Fuzzy Extractor Integration:** Bridging the ~5% PUF noise (BER) using Helper Data Algorithms (e.g., Fuzzy Commitment + Error Correction Codes) to derive a 100% perfectly stable symmetric sequence.
- [ ] **PQC Wrapper Module:** Implementing Python wrappers for Kyber (Key Exchange) and Dilithium (Signature generation).
- [ ] **Authentication State Machine:** Implementing the 5 phases of EV-EVSE-Backend communication (Enrollment → Authentication → Metering → Detection → Billing).
- [ ] **Full Ecosystem Simulation:** Running EV and EVSE actors to test time-to-authenticate overheads and security margins.

---

## Implementation Environment
- **Language:** Python 3.x
- **Baseline Libraries:** `numpy`, `matplotlib` (For PUF generation & metrics visualization)
- **Future Capabilities:** Error Correction Codes (ECC), PQC wrappers (e.g., Open Quantum Safe `liboqs-python`).
