#!/usr/bin/env python3

# Copyright (c) 2025 HomomorphicEncryption.org
# All rights reserved.
#
# This software is licensed under the terms of the Apache v2 License.
# See the LICENSE.md file for details.

"""
utils.py - Scaffolding code for running the submission.
"""

import os
import sys
import platform
import subprocess
import argparse
import json
from datetime import datetime
from pathlib import Path
from params import InstanceParams, TOY, LARGE
from typing import Tuple

# Global variable to track the last timestamp
_last_timestamp: datetime = None
# Global variable to store measured times
_timestamps = {}
_timestampsStr = {}
# Global variable to store measured sizes
_bandwidth = {}


def ensure_python_dependencies():
    """
    Check that the Python packages required by the harness are importable.
    If they are missing but the repository's virtualenv exists, re-execute the
    current script with the virtualenv's interpreter; otherwise print
    installation instructions and exit.
    """
    try:
        import numpy   # noqa: F401
        import pyaes   # noqa: F401
        return
    except ModuleNotFoundError as e:
        missing = e.name
    venv_python = Path(__file__).resolve().parent.parent / "virtualenv" / "bin" / "python3"
    if venv_python.exists() and os.environ.get("_HARNESS_REEXEC") != "1":
        print(f"[harness] Python package '{missing}' not found with {sys.executable}, "
              f"retrying with {venv_python}", flush=True)
        os.environ["_HARNESS_REEXEC"] = "1"
        os.execv(str(venv_python), [str(venv_python), *sys.argv])
    print(f"Error: required Python package '{missing}' is not installed. "
          "Install the harness dependencies first:\n"
          "    python3 -m venv virtualenv\n"
          "    source ./virtualenv/bin/activate\n"
          "    pip3 install -r requirements.txt")
    sys.exit(1)


def parse_submission_arguments(workload: str) -> Tuple[int, InstanceParams, int, int, int, str]:
    """
    Get the arguments of the submission. Populate arguments as needed for the workload.
    """
    parser = argparse.ArgumentParser(description=workload)
    parser.add_argument('size', type=int, choices=range(TOY, LARGE + 1),
                        help='Instance size (0-toy/1-small/2-medium/3-large)')
    parser.add_argument('--num_runs', type=int, default=1,
                        help='Number of times to run steps 7-14 (default: 1)')
    parser.add_argument('--seed', type=int,
                        help='Random seed for dataset generation')
    parser.add_argument('--cipher', type=str, choices=['aes', 'pasta'], default='aes',
                        help='Symmetric cipher to transcipher: aes or pasta (default: aes)')
    parser.add_argument('--mini_workload', type=int, choices=[0, 1], default=None,
                        help='Mini-workload to verify: 0 for maximum, 1 for inner product '
                             '(default: 0 for aes, 1 for pasta)')

    args = parser.parse_args()
    size = args.size
    seed = args.seed
    num_runs = args.num_runs
    cipher = args.cipher
    mini_workload = args.mini_workload
    if mini_workload is None:
        mini_workload = 1 if cipher == "pasta" else 0

    params = InstanceParams(size)
    return size, params, seed, num_runs, mini_workload, cipher


def ensure_directories(rootdir: Path, cipher: str = "aes"):
    """Check that the current directory has sub-directories
    'harness', 'scripts', and 'submissions/<cipher>'."""
    required_dirs = ['harness', 'scripts', f'submissions/{cipher}']
    for dir_name in required_dirs:
        if not (rootdir / dir_name).exists():
            print(f"Error: Required directory '{dir_name}'",
                  f"not found in {rootdir}")
            sys.exit(1)


def build_submission(script_dir: Path, submission_path: str = "./submissions/aes"):
    """
    Build the submission, including pulling dependencies as needed.
    """
    subprocess.run([script_dir / "build_task.sh", submission_path], check=True)


class TextFormat:
    BOLD = "\033[1m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    RED = "\033[31m"
    PURPLE = "\033[35m"
    RESET = "\033[0m"


def log_step(step_num: float, step_name: str, start: bool = False):
    """
    Helper function to print timestamp after each step with second precision
    """
    global _last_timestamp
    global _timestamps
    global _timestampsStr
    now = datetime.now()
    timestamp = now.strftime("%H:%M:%S")

    elapsed_str = ""
    elapsed_seconds = 0
    if _last_timestamp is not None:
        elapsed_seconds = (now - _last_timestamp).total_seconds()
        elapsed_str = f" (elapsed: {round(elapsed_seconds, 4)}s)"

    _last_timestamp = now

    if not start:
        print(f"{TextFormat.BLUE}{timestamp} [harness] {step_num}: {step_name} completed{elapsed_str}{TextFormat.RESET}")
        _timestampsStr[step_name] = f"{round(elapsed_seconds, 4)}s"
        _timestamps[step_name] = elapsed_seconds


def log_size(path: Path, object_name: str, flag: bool = False, previous: int = 0):
    """Measure the size of a directory or file on disk"""
    global _bandwidth

    if not path.exists():
        size = 0
    elif platform.system() == "Darwin":  # macOS
        result = subprocess.run(["du", "-sk", path], check=True,
                                capture_output=True, text=True)
        size = int(result.stdout.split()[0]) * 1024
    else:
        size = int(subprocess.run(["du", "-sb", path], check=True,
                                  capture_output=True, text=True).stdout.split()[0])
    if flag:
        size -= previous

    print(f"{TextFormat.YELLOW}         [harness] {object_name} size: {human_readable_size(size)}{TextFormat.RESET}")

    _bandwidth[object_name] = human_readable_size(size)
    return size


def human_readable_size(n: int):
    """Pretty print for size in bytes"""
    n_float: float = n
    for unit in ["B", "K", "M", "G", "T"]:
        if n_float < 1024:
            return f"{n_float:.1f}{unit}"
        n_float /= 1024
    return f"{n_float:.1f}P"


def save_run(path: Path, submission_report_path: Path):
    """Save the timing from the current run to disk"""
    global _timestamps
    global _timestampsStr
    global _bandwidth

    _timestampsStr["Total"] = f"{round(sum(_timestamps.values()), 4)}s"

    _timestampsRemote = {}
    if submission_report_path.exists():
        with open(submission_report_path, "r") as f:
            server_reported_times = json.load(f)
            for step_name, time_str in server_reported_times.items():
                _timestampsRemote[step_name] = f"{time_str}s"
                print(f"{TextFormat.PURPLE}         [submission] {step_name}: {time_str}s{TextFormat.RESET}")

    with open(path, "w") as f:
        json.dump({
            "Timing": _timestampsStr,
            "Bandwidth": _bandwidth,
            "Server Reported": _timestampsRemote,
        }, f, indent=2)

    print("[total latency]", f"{round(sum(_timestamps.values()), 4)}s")


def run_exe_or_python(base, file_name, *args, check=True):
    """
    If {base}/{file_name}.py exists, run it with the current Python.
    Otherwise, run {base}/build/{file_name} as an executable.
    """
    py = base / f"{file_name}.py"
    exe = base / "build" / file_name
    env = os.environ.copy()

    if py.exists():
        env["PYTHONPATH"] = "."
        cmd = [sys.executable, py, *args]
    elif exe.exists():
        cmd = [exe, *args]
    else:
        cmd = None
    if cmd is not None:
        return subprocess.run(cmd, check=check, env=env)
    return None
