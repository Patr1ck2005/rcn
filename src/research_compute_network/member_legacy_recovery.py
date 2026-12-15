"""Match an installed computer without replacing it or changing either pause.

Only the center URL from the current personal session is used. The older
coordinator address, device secrets and computer name are never copied out.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path, PureWindowsPath
import re
import subprocess
from uuid import UUID

from fastapi import HTTPException

from . import member_registration as storage
from .member_enrollment import ID_PATTERN


def _exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        # An inaccessible previous registration is never an empty slot.
        return True


def installed(home):
    return _exists(home / "machine.json") or _exists(home / "member-registration/registration.json")


def _document(path):
    return storage._json_document(storage._read_bytes(path, maximum=65536))


def _worker_root(raw):
    if not isinstance(raw, str) or not raw or len(raw) > 512:
        raise ValueError
    value = PureWindowsPath(raw)
    if (not re.fullmatch(r"[a-zA-Z]:", value.drive) or not value.is_absolute()
            or len(value.parts) < 2 or any(
                part in {".", ".."} or part.rstrip(" .") != part
                or any(char in part for char in '<>:"|?*' + chr(0)) or PureWindowsPath(part).is_reserved()
                for part in value.parts[1:])):
        raise ValueError
    if os.name != "nt":
        raise ValueError
    from ctypes import windll
    if windll.kernel32.GetDriveTypeW(value.anchor) != 3:  # DRIVE_FIXED
        raise ValueError
    return Path(value)


def local_proof(home):
    """Use the worker marker, not the hostname, as a local installation check."""
    try:
        registration = home / "member-registration"
        previous = None
        if _exists(registration / "registration.json"):
            journal = _document(registration / "registration.json")
            previous = journal.get("receipt") or {}
            if journal.get("state") != "registered" or not previous.get("machine_id"):
                raise ValueError
        if _exists(home / "machine.json"):
            machine = _document(home / "machine.json")
        else:
            machine = _document(registration / "worker-root-state.json")["manifest"]
        mid = machine["machine_id"]
        if not re.fullmatch(ID_PATTERN, mid) or (previous and previous["machine_id"] != mid):
            raise ValueError
        worker = _worker_root(machine["remote_root"])
        marker = _document(worker / ".rcn-root.json")
        identity = str(UUID(marker["root_uuid"]))
        if (marker["machine_id"] != mid or machine.get("root_uuid") is not None
                and str(UUID(machine["root_uuid"])) != identity):
            raise ValueError
        return {"machine_id": mid, "root_sha256": hashlib.sha256(identity.encode()).hexdigest()}
    except (OSError, KeyError, TypeError, ValueError, AttributeError, RecursionError, storage.MemberRegistrationError):
        raise HTTPException(409, "未能核对原机登记与工作盘标记。请在原电脑挂载原工作盘，保留所有接入文件后重试。") from None


def match(home, client, actor, expected=None, expected_root=None):
    proof = local_proof(home)
    if ((expected and proof["machine_id"] != expected)
            or (expected_root and proof["root_sha256"] != expected_root)):
        raise HTTPException(409, "检测到本机登记已变化，请使用原工作盘。")
    result = client._request("POST", "/v1/me/computers/recover", proof)
    if (not isinstance(result, dict) or result.get("machine_id") != proof["machine_id"]
            or result.get("owner_user_id") != actor or result.get("grants_execution") is not False
            or result.get("execution_configured") is not True):
        raise HTTPException(409, "中心未确认本机归属，请检查原账号和工作盘。")
    return result, proof["root_sha256"]


def public_status(remote):
    route = remote.get("return_status") or {}
    listen = route.get("listener")
    open_for_work = (remote.get("enabled") is True and remote.get("owner_mode") == "open"
                     and remote.get("admin_mode") in (None, "open"))
    return {"legacy_registration": True,
            "registration_status": "enabled" if open_for_work else "paused",
            "paused": not open_for_work,
            "owner_paused": remote.get("owner_mode") != "open",
            "center_paused": remote.get("admin_mode") not in (None, "open"),
            "listener": listen if listen in {"observed", "absent"} else "unconfirmed",
            "can_restore_link": listen == "absent" and bool(re.fullmatch("[0-9a-f]{64}", route.get("binding") or "")),
            "checked_at": route.get("checked_at"), "last_heartbeat_at": remote.get("last_heartbeat_at")}


# The only selectable action is Run() on the installed SYSTEM task. No task
# definition, file, endpoint, startup mode, stop flag or machine policy is changed.
_TASK = r"""
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$service=New-Object -ComObject Schedule.Service
$service.Connect()
$folder=$service.GetFolder('\')
$approved='C:\ProgramData\ResearchComputeNetwork\coordinator-bootstrap'
function Confirm-LocalPath([string]$path) {
    while ($path) {
        $item=Get-Item -LiteralPath $path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'linked'}
        $path=[IO.Path]::GetDirectoryName($path)
    }
}
function Get-BoundTask {
    foreach ($registered in $folder.GetTasks(1)) {
        if ($registered.Name -cnotmatch '^RCN-Member-([A-Za-z0-9_-]{1,32})-Reverse$') {continue}
        $dir=Join-Path $approved ($Matches[1].ToLowerInvariant()+'-reverse')
        $file=Join-Path $dir 'reverse-config.json'
        $wrapper=Join-Path $dir 'maintain-return-tunnel.ps1'
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {continue}
        Confirm-LocalPath $file
        if ((Get-Item -LiteralPath $file).Length -gt 16384) {throw 'config'}
        $config=Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
        $fields=@($registered.Name,$config.host,[int]$config.port,[int]$config.listener_port)
        $data=[Text.Encoding]::UTF8.GetBytes(($fields -join [char]10).ToLowerInvariant())
        $hash=[Security.Cryptography.SHA256]::Create()
        try {$key=[BitConverter]::ToString($hash.ComputeHash($data)).Replace('-','').ToLowerInvariant()}
        finally {$hash.Dispose()}
        if ($key -cne '__BINDING__') {continue}
        Confirm-LocalPath $wrapper
        $definition=$registered.Definition
        $step=$definition.Actions.Item(1)
        $pattern='^(?:(?:-NoProfile|-NonInteractive|-NoLogo|-WindowStyle\s+Hidden|-ExecutionPolicy\s+(?:Bypass|RemoteSigned|AllSigned))\s+)*-File\s+"?'+
            [regex]::Escape($wrapper)+'"?\s+-ConfigPath\s+"?'+[regex]::Escape($file)+'"?(?:\s+-Action\s+Run)?\s*$'
        if ($config.state_root.TrimEnd('\') -ine $dir -or $definition.Actions.Count -ne 1 -or
            $definition.Principal.UserId -notin 'SYSTEM','S-1-5-18','NT AUTHORITY\SYSTEM' -or
            $step.Type -ne 0 -or $step.Path -notin 'powershell.exe',(Join-Path $PSHOME 'powershell.exe') -or
            $step.Arguments -notmatch $pattern) {throw 'binding'}
        if (-not $registered.Enabled -or (Test-Path -LiteralPath (Join-Path $dir 'disabled.marker'))) {throw 'stopped'}
        return $registered
    }
    throw 'missing'
}
$task=Get-BoundTask
if ([int]$task.State -eq 3) {$null=$task.Run($null)}
elseif ([int]$task.State -notin 2,4) {throw 'disabled'}
"""


def restore(home, binding):
    """The user pressed Restore Link, after a fresh match in the same session."""
    from .member_ssh_service import run_elevated_snapshot

    if os.name != "nt" or not re.fullmatch(r"[0-9a-f]{64}", binding):
        raise HTTPException(409, "原机连接尚未核实。")
    # Use the existing hash-locked native runner. A cancelled Windows prompt,
    # disabled task or stop marker does not lead to a retry or an alternate route.
    script = _TASK.replace("__BINDING__", binding).encode("utf-8-sig")
    helper = home / ("restore-link-" + hashlib.sha256(script).hexdigest() + ".ps1")
    try:
        if not _exists(helper):
            storage._publish(helper, script)
        if storage._read_bytes(helper) != script:
            raise ValueError
        completed = run_elevated_snapshot(helper, script, timeout_s=90)
        if completed.returncode:
            raise ValueError
    except (OSError, ValueError, subprocess.SubprocessError, storage.MemberRegistrationError):
        raise HTTPException(409, "未确认原连接。请检查 Windows 确认是否取消，原连接任务是否缺失、停用或被标记为暂停。原登记和计算开关已保留。") from None
