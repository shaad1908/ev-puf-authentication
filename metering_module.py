import time
import json
import numpy as np
from pqc_manager import PQCManager

class SecureMeterSimulator:
    """
    Simulates an EVSE energy meter.
    Generates realistic charging data and securely signs it using ML-DSA-44.
    """
    def __init__(self, ev_id: str, pqc_manager: PQCManager, nominal_voltage: float = 230.0, base_current: float = 16.0):
        self.ev_id = ev_id
        self.pqc_manager = pqc_manager
        self.nominal_voltage = nominal_voltage
        self.base_current = base_current
        self.total_energy_kwh = 0.0

    def generate_normal_load(self) -> dict:
        """
        Simulates a stable charging session over a tick.
        Adds slight gaussian noise to voltage/current for realism.
        """
        # Add 1% to 2% noise
        voltage = np.random.normal(self.nominal_voltage, self.nominal_voltage * 0.01)
        current = np.random.normal(self.base_current, self.base_current * 0.02)
        
        power_kw = (voltage * current) / 1000.0
        
        # Simulate 1 minute of charging per tick (for meaningful energy accumulation)
        energy_added_kwh = power_kw * (1.0 / 60.0)
        self.total_energy_kwh += energy_added_kwh
        
        return {
            "timestamp": time.time(),
            "ev_id": self.ev_id,
            "voltage": round(voltage, 2),
            "current": round(current, 2),
            "power_kw": round(power_kw, 4),
            "total_energy_kwh": round(self.total_energy_kwh, 6)
        }

    def generate_tampered_load(self) -> dict:
        """
        Simulates a load modification/switching attack by abruptly dropping 
        the current draw to mimic an attacker bypassing the shunt resistor.
        """
        voltage = np.random.normal(self.nominal_voltage, self.nominal_voltage * 0.01)
        
        # Attack: Current drops abruptly by ~85% (e.g., bypassing the meter circuit)
        tampered_current = np.random.normal(self.base_current * 0.15, self.base_current * 0.02)
        
        power_kw = (voltage * tampered_current) / 1000.0
        energy_added_kwh = power_kw * (1.0 / 60.0)
        self.total_energy_kwh += energy_added_kwh
        
        return {
            "timestamp": time.time(),
            "ev_id": self.ev_id,
            "voltage": round(voltage, 2),
            "current": round(tampered_current, 2),
            "power_kw": round(power_kw, 4),
            "total_energy_kwh": round(self.total_energy_kwh, 6)
        }

    def sign_and_transmit(self, data_dict: dict, ml_dsa_secret_key: bytes) -> dict:
        """
        Serializes the meter data to JSON, signs it using PQCManager, 
        and packages the payload + signature.
        """
        # Serialize to bytes, ensuring consistent ordering for signature validation
        payload_bytes = json.dumps(data_dict, sort_keys=True).encode('utf-8')
        signature = self.pqc_manager.sign_metering_data(payload_bytes, ml_dsa_secret_key)
        
        return {
            "payload": data_dict,
            "signature": signature.hex()  # hex encode signature for easy transport
        }


class BackendTamperDetector:
    """
    Represents the CSMS (Charging Station Management System) / Backend.
    Verifies cryptographic signatures and performs physical anomaly detection.
    """
    def __init__(self, pqc_manager: PQCManager, max_power_delta_kw: float = 1.0):
        self.pqc_manager = pqc_manager
        # Maximum allowed sudden power change per tick
        self.max_power_delta_kw = max_power_delta_kw

    def verify_payload(self, payload: dict, signature_hex: str, ml_dsa_public_key: bytes) -> bool:
        """
        Cryptographic verification to ensure data integrity and non-repudiation.
        """
        payload_bytes = json.dumps(payload, sort_keys=True).encode('utf-8')
        signature = bytes.fromhex(signature_hex)
        return self.pqc_manager.verify_metering_data(payload_bytes, signature, ml_dsa_public_key)

    def analyze_load_profile(self, data_history: list) -> bool:
        """
        A lightweight anomaly detection method. 
        If the power_kw jumps or drops beyond a physically plausible threshold 
        for an EV battery management system, it flags a Tamper Alert.
        
        Returns: True if a tamper alert is triggered, False otherwise.
        """
        if len(data_history) < 2:
            # Need at least 2 points to detect a change
            return False
            
        current_reading = data_history[-1]
        previous_reading = data_history[-2]
        
        power_diff = abs(current_reading['power_kw'] - previous_reading['power_kw'])
        
        if power_diff > self.max_power_delta_kw:
            print(f"[!] Alert: Power delta ({power_diff:.2f} kW) exceeded threshold ({self.max_power_delta_kw:.2f} kW)")
            return True
            
        return False
