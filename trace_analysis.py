import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import re
from sklearn.cluster import KMeans


def _load_cycles(target_trace):
    """Helper to handle different trace input formats."""
    if isinstance(target_trace, pd.DataFrame):
        if target_trace.empty:
            return None
        return target_trace.iloc[0].dropna().astype(int).tolist()
    elif isinstance(target_trace, str):
        with open(target_trace, 'r') as f:
            return list(map(int, f.read().strip().split()))
    return None


def _refine_period(cycles, nominal_period):
    """Tighten the period estimate based on observed median around the nominal period."""
    close_to_period = [c for c in cycles if abs(c - nominal_period) < 250]
    if close_to_period:
        return np.median(close_to_period)
    return nominal_period


def _align_to_phase(timestamps, period):
    """
    Finds the optimal phase shift by minimizing L2 loss of periodic residuals.
    """
    best_loss = np.inf
    best_origin_idx = 0
    
    for i in range(len(timestamps)):
        residuals = (timestamps - timestamps[i]) % period
        # Map to range [-period/2, period/2]
        centered_residuals = np.minimum(residuals, period - residuals)
        loss = np.sum(centered_residuals ** 2)
        
        if loss < best_loss:
            best_loss = loss
            best_origin_idx = i
            
    return timestamps[best_origin_idx]


def plot_recovered_trace(ts, boundary_ts, cpu_freq=2.4e9):
    """
    Visualization of the recovered trace and its alignment.
    Plots cache accesses over the captured time window,
    highlighting boundary accesses in red.
    """
    to_us = lambda c: c / cpu_freq * 1e6
    to_cyc = lambda us: us * cpu_freq / 1e6
    
    plt.rcParams.update({'font.size': 14})
    is_short = ts.max() < 2_500_000
    chunk_size = 2_500_000 if is_short else 5_000_000
    fig_size = 8 if is_short else 16

    boundary_set = set(boundary_ts)
    ts_noise = [t for t in ts if t not in boundary_set]
    
    start_ts = (ts.min() // chunk_size) * chunk_size
    end_ts = ((ts.max() // chunk_size) + 1) * chunk_size
    
    for chunk_start in range(int(start_ts), int(end_ts), chunk_size):
        chunk_end = chunk_start + chunk_size
        fig, ax = plt.subplots(figsize=(fig_size, 2))
        ax.tick_params(axis='y', left=False, labelleft=False)
        
        for arr, color in ((ts_noise, 'orange'), (boundary_ts, 'red')):
            visible_points = [t for t in arr if chunk_start <= t < chunk_end]
            if visible_points:
                for t in visible_points:
                    ax.axvline(to_us(t), color=color, linewidth=0.8, alpha=0.7)
        
        ax.set_xlim(to_us(chunk_start), to_us(chunk_end))
        ax.set_xlabel("time (µs)")
        
        sec_ax = ax.secondary_xaxis('top', functions=(lambda us: to_cyc(us) / 1e3, lambda k: to_us(k * 1e3)))
        sec_ax.set_xlabel("cycles (k)")
        
        fig.tight_layout()
        plt.show()
        

def extract_bits(target_trace, period, encoding='midpoint_access', verbose=False):
    """
    Extract contiguous secret bit snippets from the target trace.
    Uses unsupervised clustering and interpolation to recover bits without training.
    """
    cycles = _load_cycles(target_trace)
    if not cycles:
        return 0, 0
    
    # Update period based on local trace characteristics
    period = _refine_period(cycles, period)
    
    # Convert inter-access cycles to cumulative timestamps
    ts = np.insert(np.cumsum(cycles), 0, 0)
    
    # Alignment and Clustering
    phase_origin = _align_to_phase(ts, period)
    residuals = (ts - phase_origin) % period
    centered_residuals = np.minimum(residuals, period - residuals)
    
    # Distinguish victim accesses from background noise using K-Means
    clusters = KMeans(n_clusters=2, n_init=10, random_state=113).fit_predict(centered_residuals.reshape(-1, 1))
    aligned_cluster_idx = np.argmin([centered_residuals[clusters == i].mean() for i in [0, 1]])
    
    # Identify indices of accesses that align with the periodic structure
    boundary_mask = (clusters == aligned_cluster_idx)
    boundary_indices = np.where(boundary_mask)[0]
    
    # Boundary Refinement (De-duplication and Outlier Removal)
    # Remove accesses that are too close to each other
    refined_indices = []
    if len(boundary_indices) > 0:
        last_idx = boundary_indices[0]
        refined_indices.append(last_idx)
        for idx in boundary_indices[1:]:
            if (ts[idx] - ts[last_idx]) >= (period * 0.75):
                refined_indices.append(idx)
                last_idx = idx
    
    boundary_ts = ts[refined_indices]

    # Bit Extraction via interpolation
    def encode_sequence(ref_points, signal_ts, probe_offset, tolerance):
        bit_val = 0
        for i in range(len(ref_points) - 1):
            start, end = ref_points[i], ref_points[i+1]
            num_steps = int(round((end - start) / period))
            
            for step in range(num_steps):
                expected_pos = start + (step * period) + probe_offset
                # Check for existence of an access within the tolerance window
                distances = np.abs(signal_ts - expected_pos)
                if np.any(distances < tolerance):
                    bit_val = (bit_val << 1) | 1
                else:
                    bit_val = (bit_val << 1) | 0
        return bit_val

    # Apply specific encoding logic based on the target implementation
    if encoding == 'single_access':
        # Every boundary access represents a bit
        raw_bits = (encode_sequence(boundary_ts, boundary_ts, 0.0, 250) << 1) | 1
    else:
        # Midpoint access: look for activity halfway between boundaries
        raw_bits = encode_sequence(boundary_ts, ts, period * 0.5, period * 0.2)

    # Post-processing (Identify the longest contiguous snippet)
    # Filter out long inactivity gaps (desynchronization)
    binary_str = bin(raw_bits)[2:]
    snippets = [s for s in re.split(r'0{12,}', binary_str) if s]
    
    if not snippets:
        return 0, 0
        
    best_snippet = max(snippets, key=len)
    final_key = int(best_snippet, 2)
    final_len = len(best_snippet)

    if verbose:
        plot_recovered_trace(ts, boundary_ts)

    return final_key, final_len


def bit_error_rate(recovered_val, reference_val, snippet_len):
    """
    Evaluate BER against the known secret by finding the best alignment.
    """
    if recovered_val is None or snippet_len == 0:
        return 1.0
        
    ref_len = reference_val.bit_length()
    if snippet_len > ref_len:
        # Swap if the recovered part is longer than reference
        recovered_val, reference_val = reference_val, recovered_val
        snippet_len, ref_len = ref_len, snippet_len

    best_error = snippet_len
    mask = (1 << snippet_len) - 1
    
    # Sliding window comparison across all possible alignments
    for shift in range(ref_len - snippet_len + 1):
        window = (reference_val >> (ref_len - snippet_len - shift)) & mask
        # bit_count() calculates Hamming distance
        current_error = (recovered_val ^ window).bit_count()
        if current_error < best_error:
            best_error = current_error
            
    return best_error / snippet_len