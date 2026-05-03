import numpy as np
import matplotlib.pyplot as plt
import os

class SRAMPUFEmulator:
    def __init__(self, size=1024, bias=0.5, noise_level=0.05):
        """
        Initializes the SRAM PUF Emulator.
        :param size: Number of PUF bits.
        :param bias: Probability of a bit being '1' (simulates manufacturing bias).
        :param noise_level: Probability of a bit flipping on a subsequent read (environmental noise).
        """
        self.size = size
        self.bias = bias
        self.noise_level = noise_level
        # True device-specific bitstring based on physical chip variations during manufacture.
        self.true_bits = np.random.choice([0, 1], size=self.size, p=[1-self.bias, self.bias])

    def read(self):
        """
        Simulates powering on the SRAM PUF and reading its value.
        Introduces random noise (bit flips) to simulate instability across power-up cycles.
        """
        # Noise mask: 1 means bit is flipped, 0 means bit stays same
        noise_mask = np.random.choice([0, 1], size=self.size, p=[1-self.noise_level, self.noise_level])
        return np.bitwise_xor(self.true_bits, noise_mask)

def calculate_fractional_hd(bits1, bits2):
    """Calculates the percentage of differing bits (Fractional Hamming Distance)."""
    return np.sum(bits1 != bits2) / len(bits1) * 100.0

def generate_puf_data_and_plots(num_devices=100, num_cycles=50, puf_size=1024):
    print("Initializing PUF Simulation...")
    os.makedirs('visualisations', exist_ok=True)
    
    # Parameters demonstrating realistic PUF imperfections:
    # 1. Bias organically set to 60% of '1's to simulate non-ideal manufacturing structures.
    # 2. Noise level set to 5% to show realistic bit instability across power cycles.
    puf_bias = 0.60
    puf_noise = 0.05
    
    # 1. Instantiate multiple devices for Inter-device analysis
    devices = [SRAMPUFEmulator(size=puf_size, bias=puf_bias, noise_level=puf_noise) for _ in range(num_devices)]
    
    print(f"Simulating {num_cycles} power cycles for Target Device...")
    
    # Target device for Intra-device (stability/reliability) analysis
    target_device = devices[0]
    
    # Collect multiple reads from the same device (power power down cycles)
    intra_readings = np.array([target_device.read() for _ in range(num_cycles)])
    
    # =========================================================
    # --- A. Stability Map Visualization (Heatmap) ---
    # =========================================================
    plt.figure(figsize=(12, 6))
    
    # Displaying first 150 bits for visual clarity in presentations
    plt.imshow(intra_readings[:, :150], cmap='binary', aspect='auto', interpolation='none')
    plt.title('Stability Map: SRAM PUF Startup Behavior (First 150 bits)', fontsize=14)
    plt.xlabel('SRAM Cell Index (Bit Position)', fontsize=12)
    plt.ylabel('Power-up Cycle', fontsize=12)
    plt.colorbar(ticks=[0, 1], label='Logical Value (0 or 1)')
    plt.tight_layout()
    plt.savefig('visualisations/puf_stability_map.png', dpi=300)
    plt.close()
    
    # =========================================================
    # --- Metrics Computation ---
    # =========================================================
    
    # 1. Bit Error Rate (BER) & Reliability
    # Compares all reads against the 'true' innate signature of the device
    ber = np.mean([calculate_fractional_hd(read, target_device.true_bits) for read in intra_readings])
    reliability_metric = 100.0 - ber
    
    # % of perfectly stable bits (bits that never flip across all 50 cycles)
    bit_means = np.mean(intra_readings, axis=0)
    stable_bits_count = np.sum((bit_means == 0.0) | (bit_means == 1.0))
    percent_perfectly_stable = (stable_bits_count / puf_size) * 100.0

    # 2. Intra-device HD Distribution (Comparisons within the SAME device across cycles)
    intra_hds = []
    for i in range(num_cycles):
        for j in range(i+1, num_cycles):
            intra_hds.append(calculate_fractional_hd(intra_readings[i], intra_readings[j]))
            
    # 3. Inter-device HD Distribution (Comparisons across DIFFERENT devices)
    print("Calculating Inter-device Metrics across all devices...")
    inter_hds = []
    
    # Read each device once
    reference_readings = [d.read() for d in devices]
    for i in range(num_devices):
        for j in range(i+1, num_devices):
            inter_hds.append(calculate_fractional_hd(reference_readings[i], reference_readings[j]))
            
    # Uniformity (How well balanced are 0s and 1s?)
    # Measured on true bits of target device
    uniformity = np.mean(target_device.true_bits) * 100.0
    
    # Uniqueness (Average Inter-device Hamming Distance)
    uniqueness = np.mean(inter_hds)

    # =========================================================
    # --- B. Intra & C. Inter Hamming Distance Visualization ---
    # =========================================================
    plt.figure(figsize=(10, 6))
    
    plt.hist(intra_hds, bins=25, alpha=0.75, color='royalblue', 
             label=f'Intra-device HD (Avg: {np.mean(intra_hds):.2f}%)')
    plt.hist(inter_hds, bins=35, alpha=0.75, color='darkorange', 
             label=f'Inter-device HD (Avg: {uniqueness:.2f}%)')
    
    plt.title('Hamming Distance Distributions: Intra-device vs Inter-device', fontsize=14)
    plt.xlabel('Fractional Hamming Distance (%)', fontsize=12)
    plt.ylabel('Frequency', fontsize=12)
    
    # Add vertical lines for averages and ideal marks
    plt.axvline(np.mean(intra_hds), color='blue', linestyle='dashed', linewidth=1.5)
    plt.axvline(np.mean(inter_hds), color='red', linestyle='dashed', linewidth=1.5)
    plt.axvline(50.0, color='black', linestyle='dotted', linewidth=1.5, label='Ideal Uniqueness (50%)')
    
    plt.legend(loc='upper right', fontsize=11)
    plt.grid(axis='y', alpha=0.4)
    plt.tight_layout()
    plt.savefig('visualisations/puf_hd_distributions.png', dpi=300)
    plt.close()

    # =========================================================
    # --- Print Results ---
    # =========================================================
    print("\n" + "="*45)
    print("      PUF EMULATOR METRICS SUMMARY")
    print("="*45)
    print(f"PUF Size             : {puf_size} bits")
    print(f"Simulation Runs      : {num_cycles} cycles / {num_devices} devices")
    print(f"Configured Bias      : {puf_bias*100}% '1's")
    print(f"Configured Noise     : {puf_noise*100}%")
    print("-" * 45)
    print(f"1. Uniformity        : {uniformity:.2f}% (Ideal: 50.00%)")
    print(f"2. Uniqueness        : {uniqueness:.2f}% (Ideal: 50.00%)")
    print(f"3. Bit Error Rate    : {ber:.2f}% (Ideal: 0.00%)")
    print(f"4. Reliability       : {reliability_metric:.2f}% (Ideal: 100.00%)")
    print(f"   - Perfectly Stable: {percent_perfectly_stable:.2f}% of total bits")
    print("="*45)
    print("\n[+] Visualization artifacts saved successfully!")
    print("    -> 'visualisations/puf_stability_map.png'")
    print("    -> 'visualisations/puf_hd_distributions.png'")

if __name__ == '__main__':
    generate_puf_data_and_plots()
