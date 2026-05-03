import os
import hashlib
import numpy as np
import bchlib

class FuzzyExtractor:
    """
    A Fuzzy Extractor (Helper Data Algorithm) for an SRAM PUF.
    
    This implementation uses a Code Offset construction with a BCH code.
    Given a 1024-bit (128-byte) PUF response with a ~4.93% Bit Error Rate (BER),
    this class derives and reliably reconstructs a stable 256-bit cryptographic key.
    
    Mathematical constraints & Design choices:
    - PUF Size: 1024 bits (128 bytes).
    - Desired Key Size: 256 bits (32 bytes).
    - To fit both the 32-byte secret and the ECC parity within the 128-byte PUF block,
      we have 128 - 32 = 96 bytes (768 bits) available for ECC parity.
    - Using a BCH code over GF(2^13) (polynomial 8219), each error corrected requires 13 bits of parity.
    - Max errors (t) = floor(768 / 13) = 59 errors.
    - 59 errors out of 1024 bits is ~5.76%, which provides a solid mathematical margin 
      over the expected 4.93% BER (approx. 50 errors on average).
    - If a larger error margin is strictly necessary (e.g., exactly 10% / 100 errors), 
      the PUF length must be extended, or the stable key size reduced (Singleton/Hamming bounds).
    """

    def __init__(self, t=59, m=13):
        """
        Initializes the Fuzzy Extractor.
        
        Args:
            t (int): The number of bit errors the BCH code can correct.
                     Default is 59 (max for 32-byte data in a 128-byte block).
            m (int): Galois field order. Default is 13 (for 8219 polynomial).
        """
        self.t = t
        self.bch = bchlib.BCH(t, m=m)
        
        # Calculate expected sizes
        self.ecc_bits = self.t * 13 # Assuming m=13
        self.ecc_bytes = (self.ecc_bits + 7) // 8
        self.secret_bytes = 128 - self.ecc_bytes # 128 bytes = 1024 bits

    def _array_to_bytes(self, puf_array):
        """Helper function to convert a numpy array of bits to bytes."""
        if isinstance(puf_array, bytes) or isinstance(puf_array, bytearray):
            return bytes(puf_array)
        # Pack bits into bytes
        return np.packbits(puf_array).tobytes()

    def enroll(self, puf_response):
        """
        Enrollment phase: Generates a stable key and helper data.
        
        Args:
            puf_response (bytes or numpy array): The 1024-bit reference PUF response.
            
        Returns:
            tuple: (stable_key (bytes), helper_data (bytes))
        """
        puf_bytes = self._array_to_bytes(puf_response)
        
        if len(puf_bytes) != 128:
            raise ValueError(f"PUF response must be exactly 128 bytes (1024 bits). Got {len(puf_bytes)}.")

        # 1. Generate a perfectly random secret (will be hashed to form the stable key)
        secret = os.urandom(self.secret_bytes)

        # 2. Encode the secret using BCH to generate Error Correction Code (ECC) parity bits
        ecc = self.bch.encode(secret)
        
        # 3. Form the codeword: Secret concatenated with ECC parity
        codeword = secret + ecc
        
        # Ensure codeword length matches PUF length (pad if necessary due to byte alignment)
        if len(codeword) < 128:
            codeword = codeword.ljust(128, b'\x00')
        elif len(codeword) > 128:
            codeword = codeword[:128]

        # 4. Generate Helper Data (W) = PUF_Response XOR Codeword
        helper_data = bytes(p_byte ^ c_byte for p_byte, c_byte in zip(puf_bytes, codeword))

        # 5. Hash the random secret to generate the 256-bit stable key
        stable_key = hashlib.sha256(secret).digest()

        return stable_key, helper_data

    def reconstruct(self, noisy_puf_response, helper_data):
        """
        Reconstruction phase: Recovers the stable key using noisy PUF and helper data.
        
        Args:
            noisy_puf_response (bytes or numpy array): The 1024-bit noisy PUF read.
            helper_data (bytes): The helper data generated during enrollment.
            
        Returns:
            bytes: The 256-bit reconstructed stable key.
            
        Raises:
            ValueError: If error correction fails (too many bit flips).
        """
        noisy_puf_bytes = self._array_to_bytes(noisy_puf_response)
        
        if len(noisy_puf_bytes) != 128:
            raise ValueError("Noisy PUF response must be exactly 128 bytes.")
        if len(helper_data) != 128:
            raise ValueError("Helper data must be exactly 128 bytes.")

        # 1. Recover the noisy codeword: Noisy_PUF XOR Helper_Data
        # C' = R' XOR W = R' XOR (R XOR C) = C XOR (R' XOR R)
        noisy_codeword = bytes(np_byte ^ h_byte for np_byte, h_byte in zip(noisy_puf_bytes, helper_data))

        # 2. Split into noisy secret and noisy ECC
        noisy_secret = noisy_codeword[:self.secret_bytes]
        noisy_ecc = noisy_codeword[self.secret_bytes:]

        # 3. Decode and correct errors using BCH
        # Convert to bytearray because bchlib.correct() requires mutable buffers
        noisy_secret_ba = bytearray(noisy_secret)
        noisy_ecc_ba = bytearray(noisy_ecc)
        
        # Calculate errors
        bitflips = self.bch.decode(noisy_secret_ba, noisy_ecc_ba)
        
        if bitflips == -1:
            raise ValueError(f"Error correction failed. Too many bit flips (exceeded {self.t}).")
            
        # Actually flip the bits in the mutable arrays
        self.bch.correct(noisy_secret_ba, noisy_ecc_ba)

        # 4. Hash the corrected secret to reconstruct the identical stable key
        stable_key = hashlib.sha256(noisy_secret_ba).digest()

        return stable_key
