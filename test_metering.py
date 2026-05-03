import os
import time
from pqc_manager import PQCManager
from metering_module import SecureMeterSimulator, BackendTamperDetector

def test_metering_simulation():
    print("=== Initializing Post-Quantum Secure Metering Framework ===")
    pqc = PQCManager()
    
    # 1. Simulate a PUF extracting a stable 32-byte key
    # In reality, this comes from fuzzy_extractor.py
    simulated_puf_seed = os.urandom(32)
    
    # 2. Generate EV's ML-DSA-44 Keypair for signing metering data
    print("-> Generating ML-DSA-44 Keys...")
    sig_pk, sig_sk = pqc.generate_deterministic_sig_keypair(simulated_puf_seed)
    
    # 3. Initialize Simulator & Detector
    ev_id = "EV-SECURE-99"
    meter = SecureMeterSimulator(ev_id, pqc, nominal_voltage=230.0, base_current=32.0) # ~7.3 kW charging
    backend = BackendTamperDetector(pqc, max_power_delta_kw=1.5) # 1.5 kW sudden change threshold
    
    # Shared state for backend
    data_history = []
    
    print("\n=== Simulating Standard Charging Loop (Ticks 1-5) ===")
    # Simulate a standard 5-tick charging loop
    for tick in range(1, 6):
        print(f"\n[Tick {tick}] - Generating Normal Load")
        
        # Meter side: Generate and Sign
        raw_data = meter.generate_normal_load()
        packet = meter.sign_and_transmit(raw_data, sig_sk)
        
        # Transport (JSON over network) -> Backend
        
        # Backend side: Verify and Analyze
        payload = packet["payload"]
        signature_hex = packet["signature"]
        
        is_valid = backend.verify_payload(payload, signature_hex, sig_pk)
        print(f"  [Crypto] Signature Valid: {is_valid}")
        
        if is_valid:
            data_history.append(payload)
            tamper_alert = backend.analyze_load_profile(data_history)
            print(f"  [Profile] Power: {payload['power_kw']:.4f} kW | Current: {payload['current']} A")
            print(f"  [Anomaly Detection] Tamper Alert: {tamper_alert}")
        else:
            print("  [!] Invalid Signature! Dropping payload.")
            
        time.sleep(0.2) # small delay for readability
        
    print("\n=== Injecting Load Modification Attack (Tick 6) ===")
    print("[Tick 6] - Simulating Physical Tamper (Shunt Bypass / Drop Current)")
    
    # Meter side: Attacker modifies the physical current measurement
    tampered_data = meter.generate_tampered_load()
    # Note: The meter's crypto module still functions perfectly, so it signs the bad physical data.
    packet = meter.sign_and_transmit(tampered_data, sig_sk)
    
    # Backend side
    payload = packet["payload"]
    signature_hex = packet["signature"]
    
    is_valid = backend.verify_payload(payload, signature_hex, sig_pk)
    print(f"  [Crypto] Signature Valid: {is_valid}")
    print("  (Note: The data is mathematically valid because the hardware signed it, but the physical reality is spoofed!)")
    
    if is_valid:
        data_history.append(payload)
        tamper_alert = backend.analyze_load_profile(data_history)
        print(f"  [Profile] Power: {payload['power_kw']:.4f} kW | Current: {payload['current']} A")
        print(f"  [Anomaly Detection] Tamper Alert: {tamper_alert}")
        
        if tamper_alert:
            print("\n!!! CRITICAL SECURITY EVENT: Tampering Detected! !!!")
            print("Action: Terminating Session. Flagging physical inspection for EVSE.")

if __name__ == "__main__":
    test_metering_simulation()
