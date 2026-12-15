"""Original Windows return task contract, using a fake task and a local test root only."""
import hashlib
import json
import os
import subprocess
from uuid import uuid4

from fastapi import HTTPException
import pytest

from research_compute_network.member_legacy_recovery import _TASK, local_proof


@pytest.mark.skipif(os.name != "nt", reason="Windows worker marker")
def test_real_local_worker_marker_and_registration_journal(tmp_path):
    worker = tmp_path / "worker"
    worker.mkdir()
    mid = "example-member-pc"
    key = str(uuid4())
    marker = {"root_uuid": key, "machine_id": mid}
    (worker / ".rcn-root.json").write_text(json.dumps(marker), encoding="utf8")
    config = {**marker, "remote_root": str(worker), "coordinator_host": "old.example"}
    local = tmp_path / "machine.json"
    local.write_text(json.dumps(config), encoding="utf8")
    proof = {"machine_id": mid, "root_sha256": hashlib.sha256(key.encode()).hexdigest()}
    assert local_proof(tmp_path) == proof
    local.write_text(json.dumps({**config, "root_uuid": str(uuid4())}), encoding="utf8")
    with pytest.raises(HTTPException):
        local_proof(tmp_path)
    local.rename(tmp_path / "inactive-machine.json")
    journal = tmp_path / "member-registration"
    journal.mkdir()
    (journal / "registration.json").write_text(json.dumps({"state": "registered",
        "receipt": {"machine_id": mid}}), encoding="utf8")
    (journal / "worker-root-state.json").write_text(json.dumps({"manifest": config}), encoding="utf8")
    assert local_proof(tmp_path) == proof
    (worker / ".rcn-root.json").write_text(json.dumps({**marker, "machine_id": "other"}), encoding="utf8")
    with pytest.raises(HTTPException):
        local_proof(tmp_path)


@pytest.mark.skipif(os.name != "nt", reason="PowerShell task adapter")
def test_recovery_task_contract_without_task_scheduler_or_uac(tmp_path):
    from research_compute_network.member_ssh_service import _powershell
    root = tmp_path / "example-reverse"
    root.mkdir()
    (root / "reverse-config.json").write_text(json.dumps(dict(state_root=str(root),
        host="center.example", port=22, listener_port=4567)), encoding="ascii")
    (root / "maintain-return-tunnel.ps1").write_text("throw 'must never run wrapper directly'")
    key = hashlib.sha256(b"rcn-member-example-reverse\ncenter.example\n22\n4567").hexdigest()
    fixture = r"""
$ErrorActionPreference='Stop'
$approved=$PSScriptRoot
$directory=Join-Path $approved 'example-reverse'
$stub=[pscustomobject]@{Type=0;Path='powershell.exe';Arguments=(
    '-NoProfile -ExecutionPolicy Bypass -File "'+$directory+'\maintain-return-tunnel.ps1" -ConfigPath "'+
    $directory+'\reverse-config.json" -Action Run')}
$actions=[pscustomobject]@{Count=1}
$actions | Add-Member -MemberType ScriptMethod -Name Item -Value {param($i) $stub}
$task=[pscustomobject]@{Name='RCN-Member-Example-Reverse';Enabled=$true;State=3;Definition=(
    [pscustomobject]@{Principal=[pscustomobject]@{UserId='SYSTEM'};Actions=$actions})}
$task | Add-Member -MemberType ScriptMethod -Name Run -Value {param($unused) $global:started++}
$folder=[pscustomobject]@{}
$folder | Add-Member -MemberType ScriptMethod -Name GetTasks -Value {param($n) $task}
$global:started=0
"""
    contract = _TASK[_TASK.index("function Confirm-LocalPath"):].replace("__BINDING__", key)
    assert "ComObject" not in contract and "Schedule.Service" not in contract
    cases = r"""
}
Invoke-Fixture
if ($global:started -ne 1) {throw 'ready'}
$task.State=4
Invoke-Fixture
$task.State=3
function Expect-Rejection {
    $rejected=$false
    try {Invoke-Fixture} catch {$rejected=$true}
    if (!$rejected -or $global:started -ne 1) {throw 'not rejected'}
}
$task.Enabled=$false
Expect-Rejection
$task.Enabled=$true
$task.Definition.Principal.UserId='example'
Expect-Rejection
$task.Definition.Principal.UserId='SYSTEM'
$saved=$stub.Arguments
$stub.Arguments=$saved.Replace('-Action Run','-Action Resume')
Expect-Rejection
$stub.Arguments=$saved
[IO.File]::WriteAllText((Join-Path $directory 'disabled.marker'),'intentional')
Expect-Rejection
if ($global:started -ne 1) {throw 'repeated task'}
"""
    # Exercise the in-memory contract like the native runner, without changing
    # local script policy. Use only the fake scheduler above, with no elevation.
    command = fixture.replace("$PSScriptRoot", "(Get-Location).Path") + "function Invoke-Fixture {\n" + contract + cases
    result = subprocess.run([_powershell(), "-NoProfile", "-NonInteractive", "-Command", command],
                            cwd=tmp_path, capture_output=True, timeout=25, creationflags=subprocess.CREATE_NO_WINDOW)
    assert result.returncode == 0, result.stderr.decode("mbcs", errors="replace")
