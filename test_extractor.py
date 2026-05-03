import numpy as np
import binascii
from fuzzy_extractor import FuzzyExtractor

def introduce_bit_flips(puf_bytes, error_count):
    """
    Introduces a specific number of random bit flips into a byte array.
    """
    # Convert bytes to numpy array of bits
    bit_array = np.unpackbits(np.frombuffer(puf_bytes, dtype=np.uint8))
    
    # Choose random indices to flip
    flip_indices = np.random.choice(len(bit_array), error_count, replace=False)
    
    # Flip the bits (XOR with 1)
    bit_array[flip_indices] ^= 1
    
    # Pack back into bytes
    return np.packbits(bit_array).tobytes()

def run_tests():
    print("=== Testing PUF Fuzzy Extractor ===")
    
    # 1. Initialize Fuzzy Extractor
    # Using t=59 which corrects ~5.76% errors over 1024 bits
    extractor = FuzzyExtractor()
    print(f"[*] Initialized Fuzzy Extractor (t={extractor.t} errors, BCH Poly={extractor.bch.bch_poly if hasattr(extractor.bch, 'bch_poly') else '8219'})")
    
    # 2. Generate a dummy 1024-bit (128-byte) reference PUF response
    reference_puf = np.random.bytes(128)
    print(f"[*] Generated Reference PUF (1024 bits)")
    
    # 3. Run Enrollment Phase
    try:
        stable_key_enroll, helper_data = extractor.enroll(reference_puf)
        print("\n--- Enrollment Phase ---")
        print(f"[+] Stable Key (Hex): {binascii.hexlify(stable_key_enroll).decode('utf-8')[:32]}...")
        print(f"[+] Helper Data Length: {len(helper_data)} bytes")
    except Exception as e:
        print(f"[-] Enrollment failed: {e}")
        return

    # 4. Introduce exactly 51 bits of noise (approx. 5% BER)
    # 1024 * 0.05 = 51.2
    error_bits = 51
    noisy_puf = introduce_bit_flips(reference_puf, error_bits)
    
    print("\n--- Noisy PUF Simulation ---")
    print(f"[*] Injected {error_bits} bit-flips (~5% BER) into reference PUF.")
    
    # Verify bit flips
    ref_bits = np.unpackbits(np.frombuffer(reference_puf, dtype=np.uint8))
    noisy_bits = np.unpackbits(np.frombuffer(noisy_puf, dtype=np.uint8))
    actual_errors = np.sum(ref_bits != noisy_bits)
    print(f"[*] Verified actual bit-flips: {actual_errors}")

    # 5. Run Reconstruction Phase
    try:
        print("\n--- Reconstruction Phase ---")
        stable_key_reconstruct = extractor.reconstruct(noisy_puf, helper_data)
        print(f"[+] Reconstructed Key (Hex): {binascii.hexlify(stable_key_reconstruct).decode('utf-8')[:32]}...")
        
        # 6. Assert keys match
        assert stable_key_enroll == stable_key_reconstruct, "Keys do not match!"
        print("\n[SUCCESS] Reconstructed key perfectly matches the enrolled key!")
        
    except Exception as e:
        print(f"\n[FAILED] Reconstruction failed: {e}")

if __name__ == "__main__":
    run_tests()
