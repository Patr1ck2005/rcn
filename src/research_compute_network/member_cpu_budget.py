"""Limit the dedicated Windows worker and all its descendants, including native solvers."""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import re
import runpy
import sys


def cpu_rate(threads: int, logical: int) -> int:
    """Windows job limits use hundredths of one percent of total CPU time."""
    if type(threads) is not int or not 1 <= threads <= 256 or logical < 2:
        raise ValueError("member_cpu_budget_invalid")
    allowed = min(threads, logical * 3 // 4)
    return max(1, (10000 * allowed) // logical)


def apply_limit(threads: int) -> int:
    """Assign this process before starting the supervisor. Never attach to other processes."""
    from ctypes import wintypes as w

    class CpuRate(ctypes.Structure):
        _fields_ = [("ControlFlags", w.DWORD), ("CpuRate", w.DWORD)]

    rate = cpu_rate(threads, os.cpu_count() or 0)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateJobObjectW
    create.argtypes, create.restype = (w.LPVOID, w.LPCWSTR), w.HANDLE
    set_info = kernel.SetInformationJobObject
    set_info.argtypes, set_info.restype = (w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD), w.BOOL
    assign = kernel.AssignProcessToJobObject
    assign.argtypes, assign.restype = (w.HANDLE, w.HANDLE), w.BOOL
    current = kernel.GetCurrentProcess
    current.argtypes, current.restype = (), w.HANDLE
    job = create(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    # JobObjectCpuRateControlInformation, ENABLE | HARD_CAP. No breakaway flag.
    budget = CpuRate(1 | 4, rate)
    if not set_info(job, 15, ctypes.byref(budget), ctypes.sizeof(budget)) or not assign(job, current()):
        error = ctypes.get_last_error()
        kernel.CloseHandle(w.HANDLE(job))
        raise ctypes.WinError(error)
    # Keep one handle until process exit. Closing it does not terminate a running child.
    return job


def run(worker: Path, threads: int, version: str) -> None:
    if not re.fullmatch("[0-9a-f]{24}", version):
        raise ValueError("member_runtime_invalid")
    script = worker / "agent" / "versions" / version / "remote-agent" / "supervisor.py"
    apply_limit(threads)
    sys.argv = [str(script), "--config", str(worker / "agent" / "machine.json"), "run"]
    runpy.run_path(str(script), run_name="__main__")


if __name__ == "__main__":
    run(Path(sys.executable).absolute().parents[2] / "worker", int(sys.argv[1]), sys.argv[2])
