import json
import subprocess
from pathlib import Path
from string import Template
from time import sleep
import docker
import pandas as pd
import ctypes
from io import StringIO


DOCKERFILE_TEMPLATE_PATH = Path("nitro.Dockerfile.template")
DOCKERFILE_OUTPUT_PATH = Path("Dockerfile")
NITRO_IMAGE_TAG = "my-enclave-image"
NITRO_EIF_PATH = Path("my-enclave.eif")


def create_nitro_dockerfile(executable):
    path = Path(executable[0])
    args = executable[1:]

    template = Template(DOCKERFILE_TEMPLATE_PATH.read_text())
    cmd_args = ""
    if args:
        cmd_args = ", " + ", ".join(json.dumps(str(a)) for a in args)

    return template.substitute(
        cmd_path=str(path),
        cmd_args=cmd_args,
    )


def launch(mode, executable, verbose=False):
    """Launch the target either as a local process or inside an AWS Nitro enclave.

    Args:
        mode: "process" or "nitro".
        executable: Process argv list for "process", or [path, *args] for "nitro".
    Returns:
        PID for "process", or None for "nitro".
    """
    if mode == "process":
        t = subprocess.Popen(executable)
        if verbose:
            print(f"[target] local process {executable} launched with PID {t.pid}")
        sleep(2)
        return t.pid

    if mode == "nitro":
        dockerfile_text = create_nitro_dockerfile(executable)
        DOCKERFILE_OUTPUT_PATH.write_text(dockerfile_text)

        if verbose:
            print(f"[target] building Docker image: {NITRO_IMAGE_TAG}")
        docker.from_env().images.build(path=".", tag=NITRO_IMAGE_TAG, rm=True)

        if verbose:
            print("[target] building Nitro enclave EIF")
        subprocess.run(
            ["sudo", "nitro-cli", "build-enclave", "--docker-uri", NITRO_IMAGE_TAG, "--output-file", str(NITRO_EIF_PATH)],
            check=True,
        )

        if verbose:
            print("[target] launching Nitro enclave")
        subprocess.run(
            ["sudo", "nitro-cli", "run-enclave", "--cpu-count", "2", "--memory", "512", "--eif-path", str(NITRO_EIF_PATH)],
            check=True,
        )
        subprocess.run(["sudo", "nitro-cli", "describe-enclaves"], check=True)
        sleep(2)
        return None

    raise ValueError(f"Unknown mode: {mode}")


def terminate(mode, target, verbose=False):
    """Terminate the running target and clean up mode-specific artifacts."""
    if mode == "process":
        if verbose:
            print(f"[target] terminating local process PID {target}")
        subprocess.run(["kill", str(target)], check=False)
        return

    if mode == "nitro":
        enclave_info = subprocess.check_output(["nitro-cli", "describe-enclaves"], text=True)
        enclaves = json.loads(enclave_info)
        if enclaves:
            enclave_id = enclaves[0]["EnclaveID"]
            if verbose:
                print(f"[target] terminating Nitro enclave {enclave_id} and cleaning up artifacts")
            subprocess.run(["sudo", "nitro-cli", "terminate-enclave", "--enclave-id", enclave_id], check=True)

        if NITRO_EIF_PATH.exists():
            NITRO_EIF_PATH.unlink()

        if DOCKERFILE_OUTPUT_PATH.exists():
            DOCKERFILE_OUTPUT_PATH.unlink()

        subprocess.run(["docker", "system", "prune", "-a", "-f"], check=True)
        return

    raise ValueError(f"Unknown mode: {mode}")


def fetch_traces(file, pos, expected_accesses):
    """Read newly appended trace rows from a file.
    Args:
        file: Open trace file handle.
        pos: Previous read offset.
        expected_accesses: Minimum number of accesses required.
    Returns:
        A tuple of (list of DataFrames, new file offset).
    """
    file.seek(pos)
    traces = [pd.read_csv(StringIO(l), skiprows=0, nrows=1, header=None, sep=' ') if len(l.split()) >= expected_accesses else pd.DataFrame()
              for l in file.read().splitlines()]
    return traces, file.tell()

def append_traces(file, traces):
    """Append trace DataFrames to a CSV file."""
    file.seek(0, 2)
    for df in traces:
        df.to_csv(file, index=False, header=False, sep=' ')
    file.flush()


class SigVal(ctypes.Union):
    _fields_ = [("sival_int", ctypes.c_int), ("sival_ptr", ctypes.c_void_p)]

libc = ctypes.CDLL('libc.so.6')
libc.sigqueue.argtypes = [ctypes.c_int, ctypes.c_int, SigVal]
libc.sigqueue.restype = ctypes.c_int

def send_signal(pid, evset=-1):
    """Send SIGUSR1 with an eviction set number to attacker process (default=-1 measureses all eviction sets)."""
    if libc.sigqueue(pid, 10, SigVal(sival_int=evset)) != 0:
        raise Exception('sigqueue failed')