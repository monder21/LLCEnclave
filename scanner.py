import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from scipy.signal import welch, find_peaks


def calculate_psd(cycles, cpu_freq_hz, slot_cycles=25, x_lim_freq=2e6):
    """
    Calculate Power Spectral Density (PSD) from inter-access cycles.
    Quantizes timing data into discrete slots.
    """
    # Convert inter-access cycles to cumulative timestamps
    timestamps = np.cumsum(cycles, dtype=np.float32) / cpu_freq_hz
    relative_times = timestamps - timestamps[0]
    
    # Define quantization parameters
    duration = relative_times[-1]
    slot_duration = slot_cycles / cpu_freq_hz
    total_slots = int(duration / slot_duration)
    
    # Map timestamps to discrete signal bins (bincount)
    slot_indices = np.floor(relative_times / slot_duration).astype(np.int32)
    slot_indices = slot_indices[slot_indices < total_slots]
    signal_amplitude = np.bincount(slot_indices, minlength=total_slots)
    
    # Estimate PSD using Welch's method. Noise reduction vs resolution tradeoff
    freqs, psd = welch(
        signal_amplitude, 
        fs=1.0 / slot_duration, 
        window='hamming', 
        nperseg=total_slots // 8, 
        noverlap=total_slots // 16, 
        return_onesided=True
    )
    
    # Apply frequency mask (typically focusing on < 2MHz)
    mask = freqs <= x_lim_freq
    return freqs[mask].astype(np.float32), psd[mask].astype(np.float32)


def is_target_match(cycles, period, cpu_freq_hz, verbose=False):
    """
    Decide if a trace matches the target set fingerprint.
    Checks for spectral peaks at the expected access frequency (CPU Freq / Period).
    """
    freqs, psd = calculate_psd(cycles, cpu_freq_hz)
    
    if freqs.size == 0 or psd.max() == 0:
        return False
        
    # Identify peak candidates using multiple prominence thresholds
    # This acts as a noise-tolerant fingerprinting mechanism
    peak_diffs = []
    prominence_ratios = [0.15, 0.2, 0.25, 0.3]
    
    for ratio in prominence_ratios:
        peaks, _ = find_peaks(psd, prominence=ratio * psd.max())
        if peaks.size >= 2:
            # Calculate frequency gaps between identified peaks
            diffs = np.diff(freqs[peaks]).tolist()
            peak_diffs.extend(diffs)
            
    if len(peak_diffs) < 3:
        return False
        
    # Heuristic: Match observed gaps against the expected ones
    expected_freq = cpu_freq_hz / period
    tolerance = 5_000 # 5kHz tolerance window
    
    # Heuristic: Look for the fundamental frequency, half, and double
    matching_diffs = [
        d for d in peak_diffs 
        if any(abs(d - h) <= tolerance for h in [expected_freq / 2, expected_freq, expected_freq * 2])
    ]
    
    # Heuristic: Match is confirmed if at least half of peak gaps align with expected frequency
    match_found = len(matching_diffs) >= (len(peak_diffs) // 2)
    
    if match_found and verbose:
        print(f"[attack] Fingerprint match: Expected {expected_freq/1e3:.2f}kHz")
        
    return match_found


def plot_trace_psd(cycles, cpu_freq_hz=2.4e9, color='crimson'):
    """Visualizes the PSD and identified peaks for debugging."""
    freqs, psd = calculate_psd(cycles, cpu_freq_hz)
    
    plt.figure(figsize=(6, 2))
    plt.plot(freqs / 1e6, psd, lw=1.5, color=color, label="PSD")
    
    # Highlight peaks used in the fingerprinting
    for ratio in [0.15, 0.2, 0.25, 0.3]:
        peaks, _ = find_peaks(psd, prominence=ratio * psd.max())
        for p in peaks:
            plt.axvline(x=freqs[p] / 1e6, color=color, ls='--', lw=0.5, alpha=0.3)
            
    plt.xlabel("Frequency (MHz)")
    plt.ylabel("PSD")
    plt.xlim(0, 2)
    plt.tight_layout()
    plt.show()


def scan(traces, period, cpu_freq_hz=2.4e9, verbose=False):
    """
    Scans multiple candidate eviction sets to find the target LLC set.
    
    Args:
        traces: List of DataFrames containing inter-access cycles.
        period: The constant-time iteration period of the victim loop.
        cpu_freq_hz: Current CPU frequency.
        verbose: If True, plots PSD of the matching trace.
    """
    print(f"[attack] Scanning {len(traces)} candidate sets for period {period}...")
    
    for set_index, df in enumerate(traces):
        if df.empty:
            continue
            
        # Clean data: Extract the first row, drop NaNs, convert to numpy
        cycles_array = df.iloc[0].dropna().values.astype(np.float32)
        
        if is_target_match(cycles_array, period, cpu_freq_hz, verbose=verbose):
            print(f"[attack] Target identified in Eviction Set Index: {set_index}")
            if verbose:
                plot_trace_psd(cycles_array, cpu_freq_hz)
            return df, set_index
            
    print("[attack] Target set not found in this scan pass.")
    return None, -1