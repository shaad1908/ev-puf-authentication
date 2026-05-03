"""
pqc_manager.py — Post-Quantum Cryptography Manager for EV Charging Security Framework

This module provides a high-level interface to liboqs for performing:
  1. ML-KEM-512 Key Encapsulation Mechanism  — session key exchange between EV & EVSE.
  2. ML-DSA-44 Digital Signatures            — signing & verifying energy metering data.

Key generation is deterministically seeded by the 256-bit PUF stable key output from the
Fuzzy Extractor (fuzzy_extractor.py). This ensures that the same PUF response always
produces the same cryptographic keypairs, binding the device's physical identity to its
post-quantum credentials.

Deterministic Seeding Strategy:
  - KEM (ML-KEM-512):  Uses liboqs' native OQS_KEM_keypair_derand(), which accepts a
                        fixed-length seed and derives the keypair internally.
  - SIG (ML-DSA-44):   No native seeded keypair API exists in liboqs for signatures.
                        Instead, we register a custom RNG callback via
                        OQS_randombytes_custom_algorithm() that feeds deterministic bytes
                        from a SHAKE-256 XOF (seeded by the PUF key). After keygen, the
                        system RNG is restored.

Dependencies:
  - liboqs-python (pip install liboqs-python)
  - hashlib       (Python standard library)

Author:  EV-PUF-Auth Research Team
Date:    2026-05-02
Version: 1.0.0
"""

import hashlib
import ctypes as ct
from ctypes import CFUNCTYPE, POINTER, c_uint8, c_size_t

import oqs
from oqs import KeyEncapsulation, Signature
import oqs.rand as oqsrand


# ──────────────────────────────────────────────────────────────────────────────
#  Algorithm Name Resolution
# ──────────────────────────────────────────────────────────────────────────────
#  liboqs ≥ 0.10.0 uses NIST standardised names (ML-KEM-512, ML-DSA-44).
#  We resolve at import time so the rest of the code is version-agnostic.
# ──────────────────────────────────────────────────────────────────────────────

# Mapping: user-facing name → list of possible liboqs identifiers (newest first)
_KEM_NAME_CANDIDATES = {
    'ML-KEM-512':  ['ML-KEM-512'],
}

_SIG_NAME_CANDIDATES = {
    'ML-DSA-44':   ['ML-DSA-44'],
}


def _resolve_kem_name(requested: str) -> str:
    """Resolve a user-requested KEM name to an algorithm string enabled in the installed liboqs."""
    enabled = oqs.get_enabled_kem_mechanisms()
    candidates = _KEM_NAME_CANDIDATES.get(requested, [requested])
    for name in candidates:
        if name in enabled:
            return name
    raise ValueError(
        f"KEM algorithm '{requested}' is not available. "
        f"Tried: {candidates}. Enabled: {list(enabled)}"
    )


def _resolve_sig_name(requested: str) -> str:
    """Resolve a user-requested signature name to an algorithm string enabled in the installed liboqs."""
    enabled = oqs.get_enabled_sig_mechanisms()
    candidates = _SIG_NAME_CANDIDATES.get(requested, [requested])
    for name in candidates:
        if name in enabled:
            return name
    raise ValueError(
        f"Signature algorithm '{requested}' is not available. "
        f"Tried: {candidates}. Enabled: {list(enabled)}"
    )


# ──────────────────────────────────────────────────────────────────────────────
#  Custom Deterministic RNG (DRBG) based on SHAKE-256
# ──────────────────────────────────────────────────────────────────────────────
#  SHAKE-256 is an extendable-output function (XOF) from the SHA-3 family.
#  Given a 32-byte PUF seed, it can produce an arbitrary-length stream of
#  pseudorandom bytes — exactly what liboqs' key generation routines need.
#
#  The callback is registered via the C function:
#      void OQS_randombytes_custom_algorithm(
#          void (*algorithm_ptr)(uint8_t *random_array, size_t bytes_to_read)
#      );
# ──────────────────────────────────────────────────────────────────────────────

# C function pointer type: void callback(uint8_t*, size_t)
_RANDOMBYTES_CALLBACK = CFUNCTYPE(None, POINTER(c_uint8), c_size_t)


class _DeterministicDRBG:
    """
    A SHAKE-256-based Deterministic Random Bit Generator.

    After being seeded with a 32-byte PUF key, it produces a continuous
    pseudorandom byte stream. Each call to __call__ advances the internal
    XOF state, ensuring no bytes are reused.

    This class also manages the ctypes callback reference to prevent
    garbage collection while the C library holds the function pointer.
    """

    def __init__(self, seed: bytes):
        """
        Initialise the DRBG with a 32-byte seed.

        Args:
            seed (bytes): The 256-bit PUF stable key.
        """
        if len(seed) != 32:
            raise ValueError(f"DRBG seed must be exactly 32 bytes, got {len(seed)}.")

        # Create a SHAKE-256 XOF instance and absorb the seed.
        # We use a domain separator to avoid collisions with other uses of the seed.
        self._shake = hashlib.shake_256(b"PQC-DRBG-v1|" + seed)

        # Track total bytes dispensed (for diagnostics / auditing)
        self._bytes_dispensed = 0

        # Pre-generate a large buffer and track position for efficiency
        # ML-KEM-512 keygen needs ~1600 bytes, ML-DSA-44 needs ~4000+ bytes.
        # We allocate 8192 bytes upfront and extend if needed.
        self._buffer = self._shake.digest(8192)
        self._offset = 0

    def get_bytes(self, n: int) -> bytes:
        """
        Return the next `n` pseudorandom bytes from the SHAKE-256 stream.

        Args:
            n (int): Number of bytes requested.

        Returns:
            bytes: The next n bytes from the deterministic stream.
        """
        # If our pre-generated buffer is exhausted, generate more.
        # Note: SHAKE-256 digest() always starts from the beginning of the stream,
        # so we need to request (offset + n) bytes and slice from offset.
        if self._offset + n > len(self._buffer):
            needed = self._offset + n
            # Round up to next 4096-byte boundary for efficiency
            alloc_size = ((needed + 4095) // 4096) * 4096
            self._buffer = self._shake.digest(alloc_size)

        result = self._buffer[self._offset : self._offset + n]
        self._offset += n
        self._bytes_dispensed += n
        return result

    def __call__(self, random_array, bytes_to_read):
        """
        ctypes callback: fill random_array with bytes_to_read deterministic bytes.

        This method signature matches:
            void (*)(uint8_t *random_array, size_t bytes_to_read)
        """
        data = self.get_bytes(bytes_to_read)
        ct.memmove(random_array, data, bytes_to_read)


# ──────────────────────────────────────────────────────────────────────────────
#  PQCManager — Main Class
# ──────────────────────────────────────────────────────────────────────────────

class PQCManager:
    """
    Post-Quantum Cryptography Manager for EV Charging Authentication.

    Provides deterministic key generation (seeded by PUF), key encapsulation
    (session key exchange), and digital signatures (metering data integrity)
    using NIST-standardised post-quantum algorithms.

    Usage:
        pqc = PQCManager()

        # --- Deterministic Key Generation (seeded by PUF) ---
        kem_pk, kem_sk = pqc.generate_deterministic_kem_keypair(puf_seed)
        sig_pk, sig_sk = pqc.generate_deterministic_sig_keypair(puf_seed)

        # --- Key Exchange (EVSE encapsulates, EV decapsulates) ---
        ciphertext, shared_secret_evse = pqc.establish_shared_secret_sender(kem_pk)
        shared_secret_ev = pqc.establish_shared_secret_receiver(ciphertext, kem_sk)
        assert shared_secret_evse == shared_secret_ev  # Both sides agree

        # --- Metering Signatures (EV signs, EVSE verifies) ---
        signature = pqc.sign_metering_data(payload, sig_sk)
        is_valid  = pqc.verify_metering_data(payload, signature, sig_pk)
    """

    def __init__(self, kem_alg: str = 'ML-KEM-512', sig_alg: str = 'ML-DSA-44'):
        """
        Initialise the PQCManager with specified algorithm names.

        The constructor resolves user-friendly algorithm names to the correct
        identifiers for the installed liboqs version.

        Args:
            kem_alg (str): KEM algorithm name. Default: 'ML-KEM-512' (FIPS 203).
            sig_alg (str): Signature algorithm name. Default: 'ML-DSA-44' (FIPS 204).
        """
        # Resolve algorithm names for the installed liboqs version
        self.kem_alg = _resolve_kem_name(kem_alg)
        self.sig_alg = _resolve_sig_name(sig_alg)

        # Store a reference to the active DRBG callback to prevent garbage collection.
        # If Python garbage-collects the callback while liboqs holds the C pointer,
        # we get a segfault.
        self._active_drbg = None
        self._active_callback = None

        print(f"[PQCManager] Initialised successfully.")
        print(f"  KEM Algorithm : {self.kem_alg}")
        print(f"  SIG Algorithm : {self.sig_alg}")
        print(f"  liboqs version: {oqs.oqs_version()}")

    # ──────────────────────────────────────────────────────────────────────
    #  Private: Deterministic Seed Application
    # ──────────────────────────────────────────────────────────────────────

    def _apply_deterministic_seed(self, seed: bytes) -> None:
        """
        Override the liboqs global RNG with a deterministic SHAKE-256 DRBG
        seeded by the PUF's 32-byte stable key.

        This method:
          1. Creates a _DeterministicDRBG instance from the seed.
          2. Wraps it as a C-compatible function pointer.
          3. Registers it via OQS_randombytes_custom_algorithm().
          4. Switches liboqs to use "custom" as the active RNG.

        IMPORTANT: After key generation, _restore_system_rng() MUST be called
        to avoid all subsequent randomness being deterministic.

        Args:
            seed (bytes): The 32-byte PUF stable key from the Fuzzy Extractor.
        """
        if len(seed) != 32:
            raise ValueError(f"PUF seed must be exactly 32 bytes (256 bits). Got {len(seed)}.")

        # 1. Create the deterministic byte source
        self._active_drbg = _DeterministicDRBG(seed)

        # 2. Wrap as a ctypes callback (preventing GC)
        self._active_callback = _RANDOMBYTES_CALLBACK(self._active_drbg)

        # 3. Register the custom RNG with the native liboqs C library.
        #    This call directly installs the callback — no separate "switch" call needed.
        #    C signature: void OQS_randombytes_custom_algorithm(void (*)(uint8_t*, size_t))
        native = oqs.native()
        native.OQS_randombytes_custom_algorithm.argtypes = [_RANDOMBYTES_CALLBACK]
        native.OQS_randombytes_custom_algorithm(self._active_callback)

    def _restore_system_rng(self) -> None:
        """
        Restore liboqs to use the system's default RNG after deterministic keygen.

        This is critical for security: after keygen, any subsequent operations
        (e.g., encapsulation) MUST use truly random bytes.
        """
        oqsrand.randombytes_switch_algorithm("system")

        # Clear references (callback must stay alive until switch completes,
        # which it has by this point since the switch is synchronous)
        self._active_drbg = None
        self._active_callback = None

    # ──────────────────────────────────────────────────────────────────────
    #  Deterministic Key Generation
    # ──────────────────────────────────────────────────────────────────────

    def generate_deterministic_kem_keypair(self, puf_seed: bytes) -> tuple:
        """
        Generate a deterministic KEM (ML-KEM-512) keypair from a PUF seed.

        Uses liboqs' native OQS_KEM_keypair_derand() which accepts a fixed seed
        and internally derives the full keypair. This is the cleanest approach
        and avoids global RNG state manipulation.

        The seed is expanded via SHAKE-256 to match the algorithm's required
        seed length (keypair_seed_length).

        Args:
            puf_seed (bytes): The 32-byte stable key from the Fuzzy Extractor.

        Returns:
            tuple: (public_key: bytes, secret_key: bytes)
        """
        if len(puf_seed) != 32:
            raise ValueError(f"PUF seed must be exactly 32 bytes. Got {len(puf_seed)}.")

        with KeyEncapsulation(self.kem_alg) as kem:
            # Determine the seed length required by the KEM algorithm
            required_seed_len = kem.details['length_keypair_seed']

            if required_seed_len == 0:
                # Fallback: algorithm doesn't support seeded keygen natively.
                # Use the custom RNG approach instead.
                print(f"  [!] {self.kem_alg} does not support native seeded keygen. "
                      f"Falling back to custom DRBG.")
                self._apply_deterministic_seed(puf_seed)
                try:
                    public_key = kem.generate_keypair()
                    secret_key = kem.export_secret_key()
                finally:
                    self._restore_system_rng()
            else:
                # Expand the 32-byte PUF seed to the required seed length using SHAKE-256.
                # Domain separation ensures KEM and SIG seeds don't collide.
                expanded_seed = hashlib.shake_256(
                    b"KEM-SEED|" + puf_seed
                ).digest(required_seed_len)

                public_key = kem.generate_keypair_seed(expanded_seed)
                secret_key = kem.export_secret_key()

        return (public_key, secret_key)

    def generate_deterministic_sig_keypair(self, puf_seed: bytes) -> tuple:
        """
        Generate a deterministic Signature (ML-DSA-44) keypair from a PUF seed.

        Since liboqs does not expose a seeded keypair API for signatures,
        this method:
          1. Installs a custom DRBG (SHAKE-256 seeded by the PUF key) as the
             global liboqs RNG via OQS_randombytes_custom_algorithm().
          2. Generates the keypair (which internally calls OQS_randombytes).
          3. Restores the system RNG to ensure operational security.

        The domain separator "SIG-SEED|" is prepended to the PUF seed before
        SHAKE-256 expansion, ensuring the signature DRBG stream is
        cryptographically independent from the KEM DRBG stream even when
        both use the same PUF seed.

        Args:
            puf_seed (bytes): The 32-byte stable key from the Fuzzy Extractor.

        Returns:
            tuple: (public_key: bytes, secret_key: bytes)
        """
        if len(puf_seed) != 32:
            raise ValueError(f"PUF seed must be exactly 32 bytes. Got {len(puf_seed)}.")

        # Create a domain-separated seed for signature key generation
        sig_seed = hashlib.sha256(b"SIG-SEED|" + puf_seed).digest()

        # Apply the deterministic DRBG
        self._apply_deterministic_seed(sig_seed)

        try:
            with Signature(self.sig_alg) as signer:
                public_key = signer.generate_keypair()
                secret_key = signer.export_secret_key()
        finally:
            # ALWAYS restore system RNG, even if keygen fails
            self._restore_system_rng()

        return (public_key, secret_key)

    # ──────────────────────────────────────────────────────────────────────
    #  Key Encapsulation (Session Key Exchange)
    # ──────────────────────────────────────────────────────────────────────

    def establish_shared_secret_sender(self, kem_public_key: bytes) -> tuple:
        """
        Encapsulate a shared secret against a KEM public key (EVSE/Backend side).

        The EVSE (or backend) uses the EV's KEM public key to encapsulate a
        fresh shared secret. The resulting ciphertext is sent to the EV, which
        can decapsulate it using its secret key.

        This operation uses the system RNG (non-deterministic) to ensure
        forward secrecy of session keys.

        Args:
            kem_public_key (bytes): The EV's KEM public key.

        Returns:
            tuple: (ciphertext: bytes, shared_secret: bytes)
        """
        with KeyEncapsulation(self.kem_alg) as kem:
            ciphertext, shared_secret = kem.encap_secret(kem_public_key)

        return (ciphertext, shared_secret)

    def establish_shared_secret_receiver(self, ciphertext: bytes, kem_secret_key: bytes) -> bytes:
        """
        Decapsulate the ciphertext to recover the shared secret (EV side).

        The EV uses its KEM secret key to decapsulate the ciphertext received
        from the EVSE, recovering the same shared secret. This shared secret
        is then used to derive session encryption keys (e.g., via HKDF).

        Args:
            ciphertext (bytes): The ciphertext from the EVSE's encapsulation.
            kem_secret_key (bytes): The EV's KEM secret key.

        Returns:
            bytes: The shared secret (identical to the sender's).
        """
        with KeyEncapsulation(self.kem_alg, secret_key=kem_secret_key) as kem:
            shared_secret = kem.decap_secret(ciphertext)

        return shared_secret

    # ──────────────────────────────────────────────────────────────────────
    #  Digital Signatures (Metering Data Integrity)
    # ──────────────────────────────────────────────────────────────────────

    def sign_metering_data(self, data: bytes, sig_secret_key: bytes) -> bytes:
        """
        Sign energy metering data using the ML-DSA-44 secret key (EV side).

        The EV signs the metering payload (kWh consumed, timestamps, etc.)
        to provide non-repudiation and integrity. The EVSE or billing backend
        can verify this signature to ensure the data has not been tampered with.

        Args:
            data (bytes): The metering payload to sign.
            sig_secret_key (bytes): The EV's signature secret key.

        Returns:
            bytes: The digital signature.
        """
        with Signature(self.sig_alg, secret_key=sig_secret_key) as signer:
            signature = signer.sign(data)

        return signature

    def verify_metering_data(self, data: bytes, signature: bytes, sig_public_key: bytes) -> bool:
        """
        Verify a signature on metering data using the ML-DSA-44 public key (EVSE side).

        The EVSE or billing backend uses the EV's public key to verify that
        the metering data was genuinely signed by the EV and has not been
        altered in transit.

        Args:
            data (bytes): The original metering payload.
            signature (bytes): The signature to verify.
            sig_public_key (bytes): The EV's signature public key.

        Returns:
            bool: True if the signature is valid, False otherwise.
        """
        with Signature(self.sig_alg) as verifier:
            is_valid = verifier.verify(data, signature, sig_public_key)

        return is_valid
