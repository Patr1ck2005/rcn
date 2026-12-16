import os
import subprocess
import sys

import pytest

from research_compute_network.member_cpu_budget import cpu_rate


def test_owner_cpu_ceiling():
    assert cpu_rate(4, 24) == 1666
    assert cpu_rate(4, 12) == 3333
    assert cpu_rate(24, 12) == 7500
    assert cpu_rate(2, 2) == 5000
    for value in (True, 0, -1, 257):
        with pytest.raises(ValueError):
            cpu_rate(value, 24)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows job objects")
def test_limit_is_inherited_by_child():
    # Isolated process. The test driver and other processes must stay outside the job.
    from research_compute_network import member_cpu_budget as budget
    child = """import ctypes as c,os
from ctypes import wintypes as w
k=c.WinDLL('kernel32',use_last_error=True)
pair=(w.DWORD*2)()
assert k.QueryInformationJobObject(None,15,c.byref(pair),c.sizeof(pair),None)
assert pair[0]==5 and pair[1]==10000//os.cpu_count(), list(pair)
"""
    script = """import subprocess,sys,runpy
m=runpy.run_path(sys.argv[1])
handle=m['apply_limit'](1)
subprocess.run([getattr(sys,"_base_executable",sys.executable),'-B','-c',sys.argv[2]],check=True)
"""
    if (os.cpu_count() or 0) < 2:
        pytest.skip("two logical CPUs required")
    subprocess.run([sys.executable, "-B", "-c", script, budget.__file__, child],
                   check=True, capture_output=True, text=True, timeout=20)
