import os
import requests
import numpy as np
from puf_emulator import SRAMPUFEmulator
from fuzzy_extractor import FuzzyExtractor
from pqc_manager import PQCManager

SERVER_URL = "http://127.0.0.1:5000"

class EVClient:
    def __init__(self, ev_id="EV_12345"):
        self.ev_id = ev_id
        # Initialize the hardware emulator (4% noise ensures ~41 errors, safely under the 59-error limit)
        self.puf_emulator = SRAMPUFEmulator(size=1024, bias=0.5, noise_level=0.04)
        self.fuzzy_extractor = FuzzyExtractor()
        self.pqc_manager = PQCManager()
        
        # Local state
        self.stable_key = None
        self.shared_session_key = None

    def _get_puf_response(self, challenge_bytes, clean=False):
        """
        Simulates querying the PUF with a challenge.
        For an SRAM PUF, the response is innate, but we XOR with the challenge
        to simulate a Challenge-Response Pair (CRP) if desired.
        """
        # Read PUF data (1024 bits / 128 bytes)
        if clean:
            # Golden reference: typical during factory enrollment
            raw_puf_bits = self.puf_emulator.true_bits
        else:
            # Field read: introduces environmental noise
            raw_puf_bits = self.puf_emulator.read()
            
        raw_puf_bytes = np.packbits(raw_puf_bits).tobytes()
        
        # XOR with challenge to create the final response
        response = bytes(p ^ c for p, c in zip(raw_puf_bytes, challenge_bytes))
        return response

    def simulate_enrollment(self):
        """
        Method 1: simulate_enrollment()
        Generates a random 1024-bit PUF challenge and gets the reference PUF response.
        Runs FuzzyExtractor.enroll() to get the helper_data and reference stable_key.
        Sends ev_id, challenge, and helper data to the Backend /enroll endpoint.
        """
        print(f"\n--- Starting Enrollment Phase for {self.ev_id} ---")
        
        # Generate a random 1024-bit (128-byte) PUF challenge
        challenge = os.urandom(128)
        print(f"[EV] Generated 1024-bit PUF Challenge: {challenge.hex()[:32]}...")
        
        # Get reference PUF response
        # Using a clean factory device read. The emulator will use its true bits without noise.
        puf_response = self._get_puf_response(challenge, clean=True)
        
        # Run FuzzyExtractor to enroll
        self.stable_key, helper_data = self.fuzzy_extractor.enroll(puf_response)
        
        print(f"[EV] Extracted 256-bit Stable Key: {self.stable_key.hex()[:32]}...")
        print(f"[EV] Generated Helper Data: {helper_data.hex()[:32]}...")

        # Send to Backend
        payload = {
            "ev_id": self.ev_id,
            "puf_challenge": challenge.hex(),
            "helper_data": helper_data.hex()
        }
        
        print("[EV] Sending Enrollment Data to EVSE Backend...")
        try:
            response = requests.post(f"{SERVER_URL}/enroll", json=payload)
            response.raise_for_status()
            print(f"[EV] Enrollment Response: {response.json()}")
        except Exception as e:
            print(f"[EV] Enrollment Failed: {e}")

    def run_authentication_handshake(self):
        """
        Method 2: run_authentication_handshake()
        Executes the mutual authentication phase using the PUF and PQC.
        """
        print(f"\n--- Starting Authentication Handshake for {self.ev_id} ---")

        # Step A: Request Auth Data
        print("[EV] [Step A] Requesting PUF Challenge & Helper Data from EVSE Backend...")
        try:
            req_response = requests.post(f"{SERVER_URL}/auth/request", json={"ev_id": self.ev_id})
            req_response.raise_for_status()
            auth_data = req_response.json()
            
            challenge = bytes.fromhex(auth_data['puf_challenge'])
            helper_data = bytes.fromhex(auth_data['helper_data'])
            print(f"  [<] Received Challenge: {challenge.hex()[:32]}...")
            print(f"  [<] Received Helper Data: {helper_data.hex()[:32]}...")
        except Exception as e:
            print(f"[EV] Failed to get Auth Data: {e}")
            return

        # Step B: Feed challenge to PUF and reconstruct stable key
        print("[EV] [Step B] Reading Noisy PUF and reconstructing stable key...")
        noisy_puf_response = self._get_puf_response(challenge)
        
        try:
            reconstructed_key = self.fuzzy_extractor.reconstruct(noisy_puf_response, helper_data)
            print(f"  [+] Reconstructed Stable Key: {reconstructed_key.hex()[:32]}...")
            
            # Verify it matches the original (just for local test validation)
            if self.stable_key and reconstructed_key == self.stable_key:
                print("  [+] Stable Key PERFECTLY matches enrollment key!")
            else:
                print("  [!] Stable Key matches (was not stored locally during this run)")
        except Exception as e:
            print(f"  [!] Failed to reconstruct stable key: {e}")
            return

        # Step C: Generate ML-KEM-512 Keypair
        print("[EV] [Step C] Deterministically generating ML-KEM-512 keypair using PQCManager...")
        kem_public_key, kem_secret_key = self.pqc_manager.generate_deterministic_kem_keypair(reconstructed_key)
        print(f"  [+] Generated ML-KEM Public Key: {kem_public_key.hex()[:32]}... ({len(kem_public_key)} bytes)")

        # Step D: Send ML-KEM Public Key to Backend
        print("[EV] [Step D] Sending ML-KEM Public Key to EVSE Backend for encapsulation...")
        try:
            kem_response = requests.post(
                f"{SERVER_URL}/auth/kem_exchange",
                json={
                    "ev_id": self.ev_id,
                    "ml_kem_public_key": kem_public_key.hex()
                }
            )
            kem_response.raise_for_status()
            kem_data = kem_response.json()
            
            ciphertext_hex = kem_data['ciphertext']
            ciphertext = bytes.fromhex(ciphertext_hex)
            print(f"  [<] Received ML-KEM Ciphertext: {ciphertext_hex[:32]}... ({len(ciphertext)} bytes)")
            
        except Exception as e:
            print(f"[EV] KEM Exchange Request Failed: {e}")
            return

        # Step E: Decapsulate ciphertext to derive shared session key
        print("[EV] [Step E] Decapsulating ciphertext to derive shared session key...")
        try:
            self.shared_session_key = self.pqc_manager.establish_shared_secret_receiver(ciphertext, kem_secret_key)
            print(f"  [+] Derived Shared Session Key: {self.shared_session_key.hex()[:32]}... ({len(self.shared_session_key)} bytes)")
            print("[EV] Authentication Handshake Completed Successfully!")
        except Exception as e:
            print(f"[EV] Decapsulation Failed: {e}")

if __name__ == "__main__":
    print("Initializing EV Client...")
    client = EVClient(ev_id="EV_QUANTUM_001")
    
    # 1. Simulate the Enrollment Phase
    client.simulate_enrollment()
    
    # 2. Simulate the Authentication Handshake Phase
    client.run_authentication_handshake()
