import asyncio
import aiohttp
import time
import os
import json
import numpy as np
import matplotlib.pyplot as plt

# Using the PQC Manager directly to pre-generate payloads for testing
from pqc_manager import PQCManager

SERVER_URL = "http://127.0.0.1:5000"

async def enroll_ev(session, ev_id, challenge_hex, helper_data_hex, sig_public_key_hex):
    """Enrolls an EV in the backend database so it can authenticate later."""
    payload = {
        "ev_id": ev_id,
        "puf_challenge": challenge_hex,
        "helper_data": helper_data_hex,
        "sig_public_key": sig_public_key_hex
    }
    async with session.post(f"{SERVER_URL}/enroll", json=payload) as response:
        return await response.json()

async def auth_kem(session, ev_id, kem_public_key_hex):
    """Hits the /auth/kem_exchange endpoint to measure PQC encapsulation performance."""
    payload = {
        "ev_id": ev_id,
        "ml_kem_public_key": kem_public_key_hex
    }
    start = time.perf_counter()
    async with session.post(f"{SERVER_URL}/auth/kem_exchange", json=payload) as response:
        await response.read()  # Ensure full response is read
        latency = time.perf_counter() - start
        return latency, response.status

async def auth_sig(session, ev_id, meter_payload, signature_hex):
    """Hits the /metering endpoint to measure ML-DSA signature verification performance."""
    payload = {
        "ev_id": ev_id,
        "payload": meter_payload,
        "signature": signature_hex
    }
    start = time.perf_counter()
    async with session.post(f"{SERVER_URL}/metering", json=payload) as response:
        await response.read()
        latency = time.perf_counter() - start
        return latency, response.status

async def run_stress_test(num_nodes: int):
    """
    Stress tests the backend by pre-generating PQC payloads for N nodes,
    then firing them concurrently.
    """
    print(f"\n[{num_nodes} Nodes] Pre-generating Post-Quantum Payloads...")
    pqc = PQCManager()
    
    nodes_data = []
    # Pre-generate data to avoid client-side bottlenecks during the timed test
    for i in range(num_nodes):
        ev_id = f"EV_STRESS_{i}"
        dummy_seed = os.urandom(32) # Simulated 256-bit PUF key
        
        # KEM
        kem_pk, kem_sk = pqc.generate_deterministic_kem_keypair(dummy_seed)
        
        # SIG
        sig_pk, sig_sk = pqc.generate_deterministic_sig_keypair(dummy_seed)
        
        # Metering Payload
        meter_payload = {
            "timestamp": time.time(),
            "ev_id": ev_id,
            "voltage": 230.0,
            "current": 16.0,
            "power_kw": 3.68,
            "total_energy_kwh": 0.5
        }
        payload_bytes = json.dumps(meter_payload, sort_keys=True).encode('utf-8')
        signature = pqc.sign_metering_data(payload_bytes, sig_sk)
        
        nodes_data.append({
            "ev_id": ev_id,
            "challenge_hex": os.urandom(128).hex(),
            "helper_data_hex": os.urandom(256).hex(), # dummy
            "kem_pk_hex": kem_pk.hex(),
            "sig_pk_hex": sig_pk.hex(),
            "meter_payload": meter_payload,
            "signature_hex": signature.hex()
        })
        
    async with aiohttp.ClientSession() as session:
        # 1. Enroll all nodes first (Not timed as part of auth stress test)
        print(f"[{num_nodes} Nodes] Enrolling EVs in backend database...")
        for data in nodes_data:
            await enroll_ev(session, data["ev_id"], data["challenge_hex"], data["helper_data_hex"], data["sig_pk_hex"])

        # 2. Fire Concurrent KEM Exchanges
        print(f"[{num_nodes} Nodes] Firing concurrent ML-KEM Encapsulation requests...")
        kem_tasks = [auth_kem(session, d["ev_id"], d["kem_pk_hex"]) for d in nodes_data]
        
        start_time = time.perf_counter()
        kem_results = await asyncio.gather(*kem_tasks)
        kem_total_time = time.perf_counter() - start_time
        
        kem_latencies = [res[0] for res in kem_results if res[1] == 200]
        kem_avg_latency = np.mean(kem_latencies) if kem_latencies else 0
        kem_throughput = len(kem_latencies) / kem_total_time
        
        # 3. Fire Concurrent ML-DSA Verifications
        print(f"[{num_nodes} Nodes] Firing concurrent ML-DSA Verification requests...")
        sig_tasks = [auth_sig(session, d["ev_id"], d["meter_payload"], d["signature_hex"]) for d in nodes_data]
        
        start_time = time.perf_counter()
        sig_results = await asyncio.gather(*sig_tasks)
        sig_total_time = time.perf_counter() - start_time
        
        sig_latencies = [res[0] for res in sig_results if res[1] == 200]
        sig_avg_latency = np.mean(sig_latencies) if sig_latencies else 0
        sig_throughput = len(sig_latencies) / sig_total_time
        
        return {
            "N": num_nodes,
            "kem_avg_latency_ms": kem_avg_latency * 1000,
            "kem_throughput_rps": kem_throughput,
            "sig_avg_latency_ms": sig_avg_latency * 1000,
            "sig_throughput_rps": sig_throughput
        }

async def main():
    print("======================================================")
    print("Backend Scalability & Stress Testing (ML-KEM & ML-DSA)")
    print("======================================================")
    
    # Run tests for different concurrency levels
    node_counts = [10, 50, 100, 200]
    results = []
    
    for n in node_counts:
        res = await run_stress_test(n)
        results.append(res)
        print(f"--- Results for N={n} ---")
        print(f"KEM - Avg Latency: {res['kem_avg_latency_ms']:.2f} ms | Throughput: {res['kem_throughput_rps']:.2f} req/s")
        print(f"SIG - Avg Latency: {res['sig_avg_latency_ms']:.2f} ms | Throughput: {res['sig_throughput_rps']:.2f} req/s")
        print("-------------------------")
        await asyncio.sleep(2) # Cool down backend

    # Generate Professional Academic Graph
    try:
        plot_results(results, node_counts)
    except Exception as e:
        print(f"Plotting failed, ensure matplotlib is installed. Error: {e}")

def plot_results(results, node_counts):
    """Generates an academic-standard plot of the stress test results."""
    kem_lat = [r["kem_avg_latency_ms"] for r in results]
    sig_lat = [r["sig_avg_latency_ms"] for r in results]
    kem_tps = [r["kem_throughput_rps"] for r in results]
    sig_tps = [r["sig_throughput_rps"] for r in results]

    fig, ax1 = plt.subplots(figsize=(10, 6))

    # Latency Plot (Left Y-Axis)
    color = 'tab:red'
    ax1.set_xlabel('Concurrent EV Nodes (N)', fontsize=12, fontweight='bold')
    ax1.set_ylabel('Average Latency (ms)', color=color, fontsize=12, fontweight='bold')
    ax1.plot(node_counts, kem_lat, marker='o', linestyle='-', color='darkred', label='ML-KEM-512 Encapsulation Latency')
    ax1.plot(node_counts, sig_lat, marker='s', linestyle='--', color='lightcoral', label='ML-DSA-44 Verification Latency')
    ax1.tick_params(axis='y', labelcolor=color)
    ax1.grid(True, linestyle=':', alpha=0.6)

    # Throughput Plot (Right Y-Axis)
    ax2 = ax1.twinx()
    color = 'tab:blue'
    ax2.set_ylabel('Throughput (Requests / Sec)', color=color, fontsize=12, fontweight='bold')
    ax2.plot(node_counts, kem_tps, marker='^', linestyle='-', color='darkblue', label='ML-KEM-512 Throughput')
    ax2.plot(node_counts, sig_tps, marker='d', linestyle='--', color='cornflowerblue', label='ML-DSA-44 Throughput')
    ax2.tick_params(axis='y', labelcolor=color)

    # Legends
    lines_1, labels_1 = ax1.get_legend_handles_labels()
    lines_2, labels_2 = ax2.get_legend_handles_labels()
    ax1.legend(lines_1 + lines_2, labels_1 + labels_2, loc='upper left', fontsize=10)

    plt.title('Backend Scalability: PQC Handshake & Metering Verification under Load', fontsize=14, fontweight='bold')
    plt.tight_layout()
    plt.savefig('backend_scalability_stress_test.png', dpi=300)
    print("\n[+] Plot successfully saved as 'backend_scalability_stress_test.png'")

if __name__ == "__main__":
    # Ensure backend_server.py is running in a separate terminal before executing this
    asyncio.run(main())
