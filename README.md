# Breaking Isolation: Last-level Cache Side-Channel Attacks on AWS Nitro Enclaves

This project presents an end-to-end demonstration of a Last-Level Cache (LLC) side-channel attack against applications running inside AWS Nitro Enclaves. It builds on prior work and shows how eviction set generation, Prime+Probe, signal processing, and noise-resilient trace analysis can be combined to recover secret-dependent access patterns made by enclave workloads in a modern cloud environment.

The attack pipeline follows these stages:
1. Construct eviction sets on the parent EC2 instance.
2. Scan candidate LLC sets to identify the target set.
3. Recover secret-dependent accesses from noisy traces.
4. Optionally evaluate BER against the known secret.

### Repository Structure
- **`main.py`** — Manages the attack lifecycle, target configurations, and result packaging.
- **`LLCFeasible/src/osc-covert-multi`** — Low-level attacker process for fast eviction set generation and Prime+Probe (included when applying `my-changes.patch` in the setup).
- **`LLCFeasible/src/ladder.c`** — Naive victim implementation performing constant-time memory accesses.
- **`scanner.py`** — Target identification using Power Spectral Density (PSD) to find the target LLC set.
- **`trace_analysis.py`** — Noise-resilient key recovery to extract secret bits from cache access traces.
- **`local.ipynb`** — Interactive notebook for local experiments with synthetic noise and BER evaluation.
- **`ec2.ipynb`** — Interactive notebook for running experiments on AWS EC2 with a Nitro Enclave.

## Setup & Hardware Requirements

Clone with `git clone --recursive <url>` to include submodules. If not possible, clone them manually using `git clone --recursive https://github.com/zzrcxb/LLCFeasible.git`

The project provides two jupyter notebooks:
- `ec2.ipynb` for running the experiment of the EC2 environment.
- `local.ipynb` for running the experiment of the local environment.

### EC2

To reproduce enclave-based experiments, the underlying host must support Nitro Enclaves. We recommend using the **r6i** family, as we tested on the Intel Ice Lake-SP microarchitecture.
Our configuration:
- Instance: `r6i.2xlarge` (8 vCPUs, Intel Ice Lake-SP)
- OS: Ubuntu Server 24.04 LTS
- Storage: 24 GiB EBS
- Nitro Enclaves: enabled

On a fresh EC2 instance, run the Nitro installation script first:
```bash
sudo chmod +x install_nitro.sh setup.sh
sudo bash ./install_nitro.sh
sudo systemctl start nitro-enclaves-allocator.service
cd /home/ubuntu/LLCEnclave
sudo bash ./setup.sh
```

If you are working outside EC2, you can still inspect the code, traces, and analysis flow locally, but the enclave-specific steps require the Nitro-enabled EC2 environment. \
We recommend using VS Code to run the Jupyter notebook remotely.

### Local

Tested on the Intel Ice Lake-SP microarchitecture (Intel Xeon Platinum 8368 @ 2.40GHz). \
Setup the virtual environment and build/load required components (e.g.`PTEditor`) using:
```bash
chmod +x setup.sh
bash ./setup.sh
```

### Running the Attack

`local.ipynb` and `ec2.ipynb` reproduce different attack scenarios against a victim target running either locally or inside a Nitro Enclave.
For instance, `naive:nitro` runs the attack against the naive implementation running inside a Nitro Enclave, and `naive_synth_noise_40k:process` runs the attack against the naive implementation running locally, but with synthetic noise injection with 40000 inter-access cycles on average.

For the selected target, `main.py` orchestrates the following steps:
1. Builds eviction sets (`osc-covert-multi`)
2. Launches the target workload (`util.py`)
3. Collects cache traces via Prime+Probe (`osc-covert-multi`)
4. Identifies the target set (`scanner.py`)
5. Extracts secret bits from traces (`trace_analysis.py`)

`AttackResult` is returned with:
- `status` — success or failure
- `bit_error_rate` — bit error rate (naive target)
- `snippet_lengths` — recovered leak lengths
- `eviction_set_attempts`, `scan_count`, `eviction_build_duration` — performance metrics

---

## Targets

### `naive`
* Constant-time single access over each bit of a randomly generated key. 
* Although control flow is constant-time, the memory access resolves to either a `target` or `dummy` cache line depending on the secret bit.
* Used to evaluate the Bit Error Rate (BER) against a randomly generated key. 
* Supports synthetic noise injection via an adjacent thread for controlled measurments.

### `ossl`
* OpenSSL-1.0.1e built with `./config -no-shared -d`. 
* Constant-time midpoint access over each bit of the secret in the Montgomery ladder.  

### `ossl_patched`
* Same as `ossl`, but with scalar randomization disabled. 
* Allows direct comparison of the recovered leakage against a known constant secret.

## Note

To highlight the exploitability of the leakage, we recover in `password_demo.mp4` multiple bit snippets of a secret string processed in the nitro enclave through single conditional accesses to a virtual address in constant time with a 4, 850-cycle period. 

## Troubleshooting

If an unrelated enclave instance is still running in the background, list active enclaves and terminate the stale one before rerunning the experiment:

```bash
sudo nitro-cli describe-enclaves
sudo nitro-cli terminate-enclave --enclave-id <ENCLAVE_ID>
```

If `osc-covert-multi` is still running, stop it before starting a new scan:
```bash
killall osc-covert-multi
```

## Acknowledgements

This project was built on top of the excellent work in [LLCFeasible](https://github.com/zzrcxb/LLCFeasible).