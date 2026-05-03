"""
test_pqc.py — Integration Test Suite for the PQCManager Module

This script simulates the full EV ↔ EVSE post-quantum authentication workflow:

  1. Mock PUF Output:     Simulates the Fuzzy Extractor producing a stable 32-byte key.
  2. Deterministic Keygen: Generates KEM & Signature keypairs seeded by the PUF key.
  3. Key Exchange:         EVSE encapsulates a session key → EV decapsulates → both agree.
  4. Metering Signature:   EV signs energy data → EVSE verifies the signature.
  5. Reproducibility:      Re-generates keypairs from the same seed to prove determinism.
  6. Tamper Detection:     Verifies that modified data fails signature verification.

Usage:
    python test_pqc.py

Author:  EV-PUF-Auth Research Team
Date:    2026-05-02
"""

import binascii
import os
import sys

from pqc_manager import PQCManager


# ──────────────────────────────────────────────────────────────────────────────
#  Utility Helpers
# ──────────────────────────────────────────────────────────────────────────────

def hex_preview(data: bytes, n: int = 32) -> str:
    """Return a truncated hex string of `data`, showing the first `n` hex chars."""
    full_hex = binascii.hexlify(data).decode('utf-8')
    if len(full_hex) > n:
        return full_hex[:n] + f"... ({len(data)} bytes total)"
    return full_hex


def section(title: str) -> None:
    """Print a formatted section header."""
    print(f"\n{'=' * 70}")
    print(f"  {title}")
    print(f"{'=' * 70}")


def step(msg: str) -> None:
    """Print a step indicator."""
    print(f"\n  [*] {msg}")


def success(msg: str) -> None:
    """Print a success message."""
    print(f"  [PASS] {msg}")


def fail(msg: str) -> None:
    """Print a failure message."""
    print(f"  [FAIL] {msg}")


# ──────────────────────────────────────────────────────────────────────────────
#  Main Test Routine
# ──────────────────────────────────────────────────────────────────────────────

def run_tests():
    """Execute the full PQC integration test suite."""

    print(f"\n{'=' * 70}")
    print(f"   PQC Module Integration Test - EV Charging Security Framework")
    print(f"{'=' * 70}")

    # ──────────────────────────────────────────────────────────────────────
    #  STEP 0: Simulate PUF Fuzzy Extractor Output
    # ──────────────────────────────────────────────────────────────────────
    section("STEP 0: Simulating PUF Fuzzy Extractor Output")

    # In production, this comes from: fuzzy_extractor.reconstruct(noisy_puf, helper_data)
    # For testing, we use a fixed 32-byte key to verify deterministic reproducibility.
    stable_key = bytes.fromhex(
        "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
    )
    assert len(stable_key) == 32, "Stable key must be 32 bytes"

    step(f"Mocked stable PUF key: {hex_preview(stable_key, 64)}")

    # ──────────────────────────────────────────────────────────────────────
    #  STEP 1: Initialise PQCManager
    # ──────────────────────────────────────────────────────────────────────
    section("STEP 1: Initialising PQCManager")

    pqc = PQCManager(kem_alg='ML-KEM-512', sig_alg='ML-DSA-44')
    success(f"PQCManager ready -- KEM: {pqc.kem_alg}, SIG: {pqc.sig_alg}")

    # ──────────────────────────────────────────────────────────────────────
    #  STEP 2: Generate Deterministic KEM Keypair (EV side)
    # ──────────────────────────────────────────────────────────────────────
    section("STEP 2: Deterministic KEM Keypair Generation (EV)")

    step("Generating ML-KEM-512 keypair from PUF seed...")
    kem_pk, kem_sk = pqc.generate_deterministic_kem_keypair(stable_key)

    success(f"KEM Public Key : {hex_preview(kem_pk)}")
    success(f"KEM Secret Key : {hex_preview(kem_sk)}")
    success(f"KEM PK size: {len(kem_pk)} bytes | SK size: {len(kem_sk)} bytes")

    # ──────────────────────────────────────────────────────────────────────
    #  STEP 3: Generate Deterministic Signature Keypair (EV side)
    # ──────────────────────────────────────────────────────────────────────
    section("STEP 3: Deterministic Signature Keypair Generation (EV)")

    step("Generating ML-DSA-44 keypair from PUF seed...")
    sig_pk, sig_sk = pqc.generate_deterministic_sig_keypair(stable_key)

    success(f"SIG Public Key : {hex_preview(sig_pk)}")
    success(f"SIG Secret Key : {hex_preview(sig_sk)}")
    success(f"SIG PK size: {len(sig_pk)} bytes | SK size: {len(sig_sk)} bytes")

    # ──────────────────────────────────────────────────────────────────────
    #  STEP 4: Key Exchange — EVSE Encapsulates, EV Decapsulates
    # ──────────────────────────────────────────────────────────────────────
    section("STEP 4: Post-Quantum Key Exchange (EVSE <-> EV)")

    step("EVSE: Encapsulating session key using EV's KEM public key...")
    ciphertext, shared_secret_evse = pqc.establish_shared_secret_sender(kem_pk)

    success(f"Ciphertext     : {hex_preview(ciphertext)}")
    success(f"EVSE Secret    : {hex_preview(shared_secret_evse, 64)}")

    step("EV: Decapsulating session key using its KEM secret key...")
    shared_secret_ev = pqc.establish_shared_secret_receiver(ciphertext, kem_sk)

    success(f"EV Secret      : {hex_preview(shared_secret_ev, 64)}")

    # Verify both sides derived the same session key
    step("Verifying shared secrets match...")
    if shared_secret_evse == shared_secret_ev:
        success("KEY EXCHANGE SUCCESSFUL -- Both sides derived identical session keys!")
    else:
        fail("KEY EXCHANGE FAILED -- Shared secrets do not match!")
        sys.exit(1)

    # ──────────────────────────────────────────────────────────────────────
    #  STEP 5: Metering Data Signature — EV Signs, EVSE Verifies
    # ──────────────────────────────────────────────────────────────────────
    section("STEP 5: Energy Metering Data Signature (EV -> EVSE)")

    metering_payload = b"Energy: 15.5 kWh | Session: 2026-05-02T17:30:00Z | StationID: EVSE-042"
    step(f"Metering payload: {metering_payload.decode()}")

    step("EV: Signing metering data with ML-DSA-44 secret key...")
    signature = pqc.sign_metering_data(metering_payload, sig_sk)

    success(f"Signature      : {hex_preview(signature)}")
    success(f"Signature size : {len(signature)} bytes")

    step("EVSE: Verifying signature using EV's public key...")
    is_valid = pqc.verify_metering_data(metering_payload, signature, sig_pk)

    if is_valid:
        success("SIGNATURE VERIFICATION PASSED -- Metering data is authentic!")
    else:
        fail("SIGNATURE VERIFICATION FAILED -- Data may be tampered!")
        sys.exit(1)

    # ──────────────────────────────────────────────────────────────────────
    #  STEP 6: Tamper Detection — Modified Data Should Fail Verification
    # ──────────────────────────────────────────────────────────────────────
    section("STEP 6: Tamper Detection Test")

    tampered_payload = b"Energy: 99.9 kWh | Session: 2026-05-02T17:30:00Z | StationID: EVSE-042"
    step(f"Tampered payload: {tampered_payload.decode()}")

    step("EVSE: Verifying original signature against tampered data...")
    is_valid_tampered = pqc.verify_metering_data(tampered_payload, signature, sig_pk)

    if not is_valid_tampered:
        success("TAMPER DETECTION PASSED -- Forged data correctly rejected!")
    else:
        fail("TAMPER DETECTION FAILED -- Forged data was incorrectly accepted!")
        sys.exit(1)

    # ──────────────────────────────────────────────────────────────────────
    #  STEP 7: Deterministic Reproducibility Test
    # ──────────────────────────────────────────────────────────────────────
    section("STEP 7: Deterministic Reproducibility Test")

    step("Re-generating KEM keypair from the same PUF seed...")
    kem_pk_2, kem_sk_2 = pqc.generate_deterministic_kem_keypair(stable_key)

    if kem_pk == kem_pk_2 and kem_sk == kem_sk_2:
        success("KEM REPRODUCIBILITY PASSED -- Same seed produces identical keypair!")
    else:
        fail("KEM REPRODUCIBILITY FAILED -- Keypairs differ!")
        sys.exit(1)

    step("Re-generating Signature keypair from the same PUF seed...")
    sig_pk_2, sig_sk_2 = pqc.generate_deterministic_sig_keypair(stable_key)

    if sig_pk == sig_pk_2 and sig_sk == sig_sk_2:
        success("SIG REPRODUCIBILITY PASSED -- Same seed produces identical keypair!")
    else:
        fail("SIG REPRODUCIBILITY FAILED -- Keypairs differ!")
        sys.exit(1)

    # ──────────────────────────────────────────────────────────────────────
    #  Summary
    # ──────────────────────────────────────────────────────────────────────
    section("TEST SUMMARY")
    print("""
  All tests passed successfully:

    [PASS] KEM keypair generation (deterministic, PUF-seeded)
    [PASS] SIG keypair generation (deterministic, PUF-seeded)
    [PASS] Post-quantum key exchange (encapsulation/decapsulation)
    [PASS] Digital signature (sign/verify metering data)
    [PASS] Tamper detection (modified data rejected)
    [PASS] Deterministic reproducibility (same seed -> same keys)

  The PQC module is ready for integration with the EV Charging Framework.
""")


if __name__ == "__main__":
    run_tests()
