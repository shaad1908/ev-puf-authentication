import time
import psutil
import tracemalloc
import sys

from integration_pipeline import IntegrationPipeline

class PowerProfiler:
    """
    Wraps the complete integration pipeline to profile total execution time,
    CPU utilization, memory allocation, and estimates embedded energy consumption.
    """
    def __init__(self, tdp_watts=2.5):
        """
        tdp_watts: The Thermal Design Power (TDP) or average power draw of the 
                   target embedded platform in Watts. (e.g., 2.5W for a typical ARM Cortex).
        """
        self.tdp_watts = tdp_watts
        # Initialize pipeline in quiet mode so prints don't affect timing too much
        self.pipeline = IntegrationPipeline(puf_noise_level=0.0493, verbose=False)
        
    def run_profiling(self):
        process = psutil.Process()
        
        print(f"=== System-Wide Power & Energy Profiling ===")
        print(f"Target Embedded TDP: {self.tdp_watts} Watts")
        print("Running full end-to-end authentication loop...\n")
        
        # Start tracking memory allocations
        tracemalloc.start()
        
        # Record start times
        start_time_wall = time.perf_counter()
        start_cpu_times = process.cpu_times()
        
        # Execute the full pipeline (Enrollment -> Authentication -> Metering)
        self.pipeline.run_pipeline()
        
        # Record end times
        end_cpu_times = process.cpu_times()
        end_time_wall = time.perf_counter()
        
        # Get memory stats
        current_mem, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        
        # Calculate metrics
        wall_time_s = end_time_wall - start_time_wall
        
        # CPU time = User time + System time
        cpu_time_s = (end_cpu_times.user - start_cpu_times.user) + \
                     (end_cpu_times.system - start_cpu_times.system)
                     
        # Estimate Energy (Joules) = Power (Watts) * Time (s)
        # Using CPU time provides a better estimate of active compute energy
        estimated_energy_joules = self.tdp_watts * cpu_time_s
        
        # Print Report
        print("=== Profiling Results ===")
        print(f"Execution Time (Wall Clock): {wall_time_s:.4f} seconds")
        print(f"Total CPU Compute Time:      {cpu_time_s:.4f} seconds")
        print(f"Peak Memory Allocation:      {peak_mem / (1024 * 1024):.4f} MB")
        print(f"Est. Energy Consumption:     {estimated_energy_joules:.6f} Joules")
        print("=========================")

if __name__ == '__main__':
    # You can adjust the TDP based on your exact hardware target
    # e.g., Raspberry Pi 4 is ~3.0W idle/load avg, standard ARM MCU is lower.
    profiler = PowerProfiler(tdp_watts=2.5)
    profiler.run_profiling()
