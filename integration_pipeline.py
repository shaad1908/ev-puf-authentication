import os
import time
import numpy as np

# Import the existing modules
# If any module is missing, we assume its interface based on the user's description.
from puf_emulator import SRAMPUFEmulator
from fuzzy_extractor import FuzzyExtractor
from pqc_manager import PQCManager
from metering_module import SecureMeterSimulator, BackendTamperDetector

class IntegrationPipeline:
    """
    Simulates the entire lifecycle (Enrollment -> Authentication -> Metering)
    in a single synchronous loop for profiling and debugging without network overhead.
    """
    def __init__(self, puf_noise_level=0.0493, verbose=True):
        self.verbose = verbose
        # Initialize hardware emulator with ~4.93% BER as per Phase 1 findings
        self.puf_emulator = SRAMPUFEmulator(size=1024, bias=0.5, noise_level=puf_noise_level)
        self.fuzzy_extractor = FuzzyExtractor()
        self.pqc_manager = PQCManager()
        
        self.ev_id = "EV_QUANTUM_001"
        self.backend_detector = BackendTamperDetector(pqc_manager=self.pqc_manager, max_power_delta_kw=1.0)
        
        # Simulated "Backend Database" state
        self.backend_db = {
            "challenge": None,
            "helper_data": None,
            "sig_public_key": None
        }
        
        # EV Local state
        self.ev_kem_sk = None
        self.ev_sig_sk = None
        self.shared_session_key_ev = None
        self.shared_session_key_backend = None

    def log(self, msg):
        if self.verbose:
            print(msg)

    def run_pipeline(self):
        """
        Executes the end-to-end integration pipeline synchronously.
        """
        self.log("\n" + "="*50)
        self.log(" PHASE 1: ENROLLMENT (Factory Setting)")
        self.log("="*50)
        
        # 1. EV generates a 1024-bit (128-byte) PUF challenge
        challenge = os.urandom(128)
        self.backend_db["challenge"] = challenge
        
        # 2. Get Reference PUF Response (clean, no noise)
        raw_puf_bits = self.puf_emulator.true_bits
        raw_puf_bytes = np.packbits(raw_puf_bits).tobytes()
        reference_response = bytes(p ^ c for p, c in zip(raw_puf_bytes, challenge))
        
        # 3. Fuzzy Extractor Enrollment
        # The Fuzzy Extractor uses Code Offset + BCH error correction to generate helper data
        # and a perfectly stable 256-bit key.
        stable_key, helper_data = self.fuzzy_extractor.enroll(reference_response)
        self.backend_db["helper_data"] = helper_data
        self.log(f"[EV] Extracted 256-bit Stable Key: {stable_key.hex()[:16]}...")
        
        # 4. Generate ML-DSA-44 Signature Keypair for Metering
        # The 256-bit stable key is fed to SHAKE-256 to deterministically seed liboqs
        sig_pk, sig_sk = self.pqc_manager.generate_deterministic_sig_keypair(stable_key)
        self.backend_db["sig_public_key"] = sig_pk
        self.log(f"[Backend] Registered ML-DSA-44 Public Key for EV.")


        self.log("\n" + "="*50)
        self.log(" PHASE 2: CONNECTION & KEY RECONSTRUCTION (Field Operation)")
        self.log("="*50)
        
        # 1. EV reads noisy PUF response (simulating field environmental noise)
        noisy_puf_bits = self.puf_emulator.read()
        noisy_puf_bytes = np.packbits(noisy_puf_bits).tobytes()
        noisy_response = bytes(p ^ c for p, c in zip(noisy_puf_bytes, self.backend_db["challenge"]))
        
        # 2. Reconstruct stable key using helper data
        reconstructed_key = self.fuzzy_extractor.reconstruct(noisy_response, self.backend_db["helper_data"])
        self.log(f"[EV] Reconstructed Stable Key: {reconstructed_key.hex()[:16]}...")
        assert stable_key == reconstructed_key, "CRITICAL: PUF Key reconstruction failed due to excessive noise!"


        self.log("\n" + "="*50)
        self.log(" PHASE 3 & 4: CRYPTOGRAPHIC SETUP & MUTUAL AUTHENTICATION")
        self.log("="*50)
        
        # 1. EV Deterministically generates KEM & SIG keys using the reconstructed key
        kem_pk, self.ev_kem_sk = self.pqc_manager.generate_deterministic_kem_keypair(reconstructed_key)
        ev_sig_pk, self.ev_sig_sk = self.pqc_manager.generate_deterministic_sig_keypair(reconstructed_key)
        
        assert self.backend_db["sig_public_key"] == ev_sig_pk, "CRITICAL: Signature public key mismatch!"
        self.log("[EV] ML-KEM & ML-DSA keypairs deterministically generated.")
        
        # 2. KEM Exchange (EV -> Backend -> EV)
        self.log("[EV] Sending ML-KEM Public Key to Backend...")
        ciphertext, self.shared_session_key_backend = self.pqc_manager.establish_shared_secret_sender(kem_pk)
        
        self.log("[Backend] Encapsulated Secret. Sending Ciphertext to EV...")
        self.shared_session_key_ev = self.pqc_manager.establish_shared_secret_receiver(ciphertext, self.ev_kem_sk)
        
        assert self.shared_session_key_ev == self.shared_session_key_backend, "CRITICAL: Session key mismatch!"
        self.log(f"[Success] Mutual Authentication Complete. Session Key: {self.shared_session_key_ev.hex()[:16]}...")


        self.log("\n" + "="*50)
        self.log(" PHASE 5: SECURE METERING SIMULATION & ANOMALY DETECTION")
        self.log("="*50)
        
        meter_sim = SecureMeterSimulator(self.ev_id, self.pqc_manager)
        data_history = []
        
        # Simulate 3 normal charging ticks
        for i in range(1, 4):
            data = meter_sim.generate_normal_load()
            signed_payload = meter_sim.sign_and_transmit(data, self.ev_sig_sk)
            
            # Backend verification
            is_valid = self.backend_detector.verify_payload(
                signed_payload['payload'], 
                signed_payload['signature'], 
                self.backend_db["sig_public_key"]
            )
            data_history.append(signed_payload['payload'])
            tamper_alert = self.backend_detector.analyze_load_profile(data_history)
            
            self.log(f"[Tick {i}] Valid Sig: {is_valid} | Power: {data['power_kw']:.2f}kW | Anomaly: {tamper_alert}")

        # Simulate 1 tampered tick (Load modification attack)
        self.log("\n[!] Simulating Load Modification Attack...")
        data = meter_sim.generate_tampered_load()
        signed_payload = meter_sim.sign_and_transmit(data, self.ev_sig_sk)
        
        is_valid = self.backend_detector.verify_payload(
            signed_payload['payload'], 
            signed_payload['signature'], 
            self.backend_db["sig_public_key"]
        )
        data_history.append(signed_payload['payload'])
        tamper_alert = self.backend_detector.analyze_load_profile(data_history)
        
        self.log(f"[Tick 4 - ATTACK] Valid Sig: {is_valid} | Power: {data['power_kw']:.2f}kW | Anomaly: {tamper_alert}")
        self.log("="*50 + "\nPipeline Execution Completed Successfully.")

if __name__ == '__main__':
    pipeline = IntegrationPipeline()
    pipeline.run_pipeline()
