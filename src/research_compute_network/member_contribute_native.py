"""One owner-confirmed Windows action. No SSH, no public listener or credential transfer."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sys
import xml.etree.ElementTree as ET

from . import member_execution_identity as native
from . import member_registration as storage
from .member_exchange import APPROVED, require, write, store
from .member_runtime import CONFIG, validate_runtime_archive
from .member_supervisor_startup import _xml

# Install the pinned worker under the same dedicated non-admin identity as the
# original installer. Its task cannot read the owner's personal network session.
WORKER = r"""
Assert-Identity
$root=$c.worker_root
Unlinked $root
$marker=Join-Path $root '.rcn-root.json'
if(Test-Path -LiteralPath $root){
 if(Test-Path -LiteralPath $marker){
  $before=Read $marker
  if($before.root_uuid -cne $c.root_uuid -or $before.machine_id -cne $c.machine_id){throw 'Different worker'}
 }elseif(@(Get-ChildItem -LiteralPath $root -Force).Count){throw 'Not an empty worker'}
}
$null=[IO.Directory]::CreateDirectory($root)
Protect $root 'ReadAndExecute' 'ReadAndExecute'
if(-not(Test-Path -LiteralPath $marker)){Save $marker @{schema_version=1;root_uuid=$c.root_uuid;machine_id=$c.machine_id}}
$agent=Join-Path $root 'agent'
$null=[IO.Directory]::CreateDirectory($agent)
$version=Join-Path $agent ('versions\'+$c.version)
Unlinked $version
$null=[IO.Directory]::CreateDirectory($version)
foreach($e in $c.science.PSObject.Properties){
 $dst=Join-Path $version $e.Name
 $source=Join-Path $c.sealed $e.Name
 Unlinked $source;Unlinked $dst
 $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dst))
 if(-not(Test-Path -LiteralPath $dst)){
  [IO.File]::Copy($source,$dst,$false)
 }
 if((Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant() -cne $e.Value){throw 'Sealed worker mismatch'}
}
if(@(Get-ChildItem -LiteralPath $version -Recurse -File -Force).Count -ne @($c.science.PSObject.Properties).Count){throw 'Unknown worker file'}
$cfg=Join-Path $agent 'machine.json'
if(Test-Path -LiteralPath $cfg){
 $old=Read $cfg
 foreach($k in $c.config.PSObject.Properties.Name){if($old.$k -cne $c.config.$k){throw 'Configuration conflict'}}
}else{Save $cfg $c.config}
Protect $cfg 'ReadAndExecute' 'ReadAndExecute'
Protect $marker 'ReadAndExecute' 'ReadAndExecute'
Protect (Join-Path $agent 'versions') 'ReadAndExecute' 'ReadAndExecute'
foreach($part in @('spool','cache','runs','logs','quarantine')){
 $dir=Join-Path $root $part;Unlinked $dir;$null=[IO.Directory]::CreateDirectory($dir)
 Protect $dir 'Modify' 'Modify'
}
Protect $agent 'ReadAndExecute' 'Modify'
$tree=[xml]::new();$tree.XmlResolver=$null;$tree.LoadXml($c.xml)
$principal=$tree.SelectSingleNode("//*[local-name()='Principals']/*[local-name()='Principal']")
$principal.UserId=$c.execution_sid
$principal.LogonType='Password'
$c.xml=$tree.OuterXml
"""


def build_spec(state, descriptor, archive, staging, *, owner, software, files):
    from types import SimpleNamespace
    version = descriptor["runtime_version"]
    require(len(version) == 24 and all(i in "0123456789abcdef" for i in version))
    require(descriptor["root_uuid"] == state["root_uuid"] and descriptor["machine_id"] == state["machine_id"])
    require(descriptor["runtime"]["sha"] == APPROVED)
    release = SimpleNamespace(archive_sha256=APPROVED, runtime_version=version,
                              supervisor_sha256=descriptor["supervisor_sha"])
    contents = validate_runtime_archive(archive.read_bytes(), release=release)
    require(json.loads(contents["runtime-manifest.json"])["version"] == version)
    spec = native._public_spec(state["root_uuid"], owner)
    root = Path(spec["worker_root"])
    python = root.parent / "runtime/python/python.exe"
    sealed = staging / "approved" / version
    for filename, data in contents.items():
        write(sealed / filename, data)
    manifest = storage._json_bytes(files)
    manifest_path = staging / ("dependencies-" + hashlib.sha256(manifest).hexdigest() + ".json")
    write(manifest_path, manifest)
    cfg = dict(machine_id=state["machine_id"], root_uuid=spec["root_uuid"], remote_root=str(root),
               python_executable=str(python), runtime_version=version, comsol_root=state["comsol_root"],
               comsol_version="6.4", max_concurrent_units=1, target_concurrent_units=1,
               disk_reserve_gib=10, c_drive_reserve_gib=10)
    xml = _xml(root, python.with_name("pythonw.exe"), spec["owner_sid"], state["task_start"], version)
    from .member_cpu_budget import cpu_rate
    import os
    threads = state["choice_preferences"]["max_cpus"]
    cpu_rate(threads, os.cpu_count() or 0)
    start = xml.index("<Arguments>") + len("<Arguments>")
    end = xml.index("</Arguments>", start)
    xml = xml[:start] + f"-B -m research_compute_network.member_cpu_budget {threads} {version}" + xml[end:]
    require(ET.fromstring(xml).tag.endswith("Task"))
    return {**spec, "machine_id":state["machine_id"], "config":cfg, "version":version, "sealed":str(sealed),
            "science":{k:hashlib.sha256(data).hexdigest() for k,data in contents.items()},
            "manifest_path":str(manifest_path), "manifest_sha256":hashlib.sha256(manifest).hexdigest(),
            "source_runtime":str(software), "start":True, "xml":xml,
            "task_name":"RCN-Member-"+spec["root_uuid"]+"-Supervisor"}


def install(state, descriptor, archive, staging):
    from .member_client_installer import verify_snapshot
    release = Path(sys.executable).absolute().parent.parent.parent
    manifest = verify_snapshot(release)
    require(shutil.disk_usage(release).free >= 11 * 1024**3, "member_disk_reserve")
    owner = native.current_owner()
    spec = build_spec(state, descriptor, archive, staging, owner=owner, software=release / "runtime",
                      files=manifest["runtime_files"])
    native._elevate(spec, native.INSTALL + native.PROVISION + WORKER + native.REGISTER_TASK, staging)
    return native.observe_identity(state["root_uuid"], owner_sid=owner["sid"])
