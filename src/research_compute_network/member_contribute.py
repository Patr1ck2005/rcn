"""Owner-controlled, outbound-only member agent. No job commands or paths from the browser."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from uuid import UUID, uuid4
import zipfile

from fastapi import HTTPException

from . import member_registration as storage
from .client import RcnApiError
from .member_exchange import (APPROVED, ENDPOINT, PROFILES, CHUNK, append, check_digest, chunk,
                              describe, name, read, relative, require, store, verify_manifest)
from .hashing import sha256_file


class OwnerChannel:
    def __init__(self, manager, state, client):
        self.state = state
        self.base = manager.root / "channel"
        self.client = client
        manager._scope(state, client=client, actor_id=state["actor_id"])
        self.url = ENDPOINT + UUID(state["root_uuid"]).hex + "/contribute"
        self.proof = {"machine_id": state["machine_id"]}
        if state.get("legacy_registration"):
            from .member_legacy_recovery import local_proof
            marker = local_proof(manager.root.parent.parent)
            require(marker == {"machine_id":state["machine_id"], "root_sha256":state["original_root_sha256"]})
            self.proof.update(marker)
        else:
            self.proof["proof"] = storage._read_bytes(manager.root / "registration/machine-token").decode("ascii").strip()

    def call(self, action, **data):
        return self.client._request("POST", self.url, {**data, **self.proof, "action":action})

    def download(self, path, info, action, **params):
        sha = check_digest(info["sha"])
        if path.is_file():
            storage._unlinked(path)
            require(sha256_file(path) == sha)
            return
        partial = path.with_name(path.name + "." + sha + ".part")
        storage._unlinked(partial)
        offset = partial.stat().st_size if partial.is_file() else 0
        if offset == info["size"] and offset > 0:
            offset = ((offset - 1)//CHUNK)*CHUNK
        while offset < info["size"]:
            reply = self.call(action, offset=offset, **params)
            offset = append(path, info, offset, reply["chunk"])
        require(path.is_file() and sha256_file(path) == sha)

    def upload(self, folder, key, params):
        paths = verify_manifest(folder, key)
        target = self.base / (name(key["external_run_id"]) + ".zip")
        if not target.exists():
            temp = target.with_name(uuid4().hex + ".tmp")
            with zipfile.ZipFile(temp, "x", compression=zipfile.ZIP_DEFLATED) as archive:
                for item in sorted(paths):
                    source = folder / relative(item)
                    storage._unlinked(source)
                    archive.write(source, arcname=item)
            temp.rename(target)
        info = describe(target)
        offset = 0
        while offset < info["size"]:
            response = self.call("result", offset=offset, info=info, chunk=chunk(target, offset), **params)
            if response.get("closed"):
                return
            require(offset < response["offset"] <= info["size"])
            offset = response["offset"]

    def service_offer(self, offer, *, start):
        identity = offer["key"]
        run = name(identity["external_run_id"])
        require(identity["machine_id"] == self.state["machine_id"]
                and identity["runtime_version"] == self.state["runtime_version"]
                and identity["profile_id"] in PROFILES | {"rcn-safe-fake-v1"})
        params = {"external":run, "request_hash":check_digest(identity["request_hash"])}
        root = Path(self.state["work_root"])
        spool = root / "spool"
        status = spool / "status" / (run + ".json")
        ready = spool / "incoming" / (run + ".ready")
        published = self.base / (run + ".submitted")
        if not status.exists():
            if not start or published.exists() or ready.exists():
                return
            cache = offer.get("cache")
            if cache:
                filename = relative(cache["filename"])
                require(len(filename.parts) == 1)
                self.download(root / "cache/objects" / check_digest(cache["sha"]) / filename, cache, "cache", **params)
            staged = spool / "incoming" / (run + ".transfer")
            self.download(staged, offer["bundle"], "bundle", **params)
            with zipfile.ZipFile(staged) as z:
                require(z.getinfo("request.json").file_size <= 262144)
                request = json.loads(z.read("request.json"))
                require(all(request.get(k) == identity[k] for k in (
                    "machine_id","external_run_id","job_id","work_unit_id","runtime_version","profile_id","request_hash")))
                require(request.get("dispatch_state", "queued") == "queued")
            # Durable intent permits only this exact rename on recovery.
            intent = self.base / (run + ".intent")
            store(intent, identity)
            if not status.exists() and not ready.exists():
                staged.rename(ready)
                store(published, identity)
            return
        raw = read(status)
        require(all(raw[k] == identity[k] for k in ("machine_id","external_run_id","request_hash",
                                                   "job_id","work_unit_id")))
        if offer.get("cancel") and raw["state"] in {"queued","running"}:
            store(spool / "cancel" / (run + ".json"), {"external_run_id":run})
        reply = self.call("status", status=raw, **params)
        if reply.get("upload"):
            rel = relative(raw["remote_relative_path"])
            require(rel.parts[0] == "runs" and raw["state"] == "completed")
            self.upload(root / rel / "output", identity, params)
            require(self.call("status", status=raw, **params).get("received"))

    def tick(self):
        state = self.state
        identity = state["pull_identity"]
        root = Path(identity["worker_root"])
        require(str(root) == state["work_root"] and identity["root_uuid"] == state["root_uuid"])
        control = read(root.parent / "owner-control/state.json")
        require(control["owner_sid"] == identity["owner_sid"] and control["root_uuid"] == identity["root_uuid"])
        revision = state["choice_revision"]
        paused = state["paused"] or control["paused"] or control["retired"]
        if paused:
            self.call("pause", revision=revision)
        status = read(root / "agent/status.json")
        from .remote_agent.member_session_gate import logged_on_sids
        require(identity["owner_sid"] in logged_on_sids())
        require(status["root_uuid"] == state["root_uuid"] and status["machine_id"] == state["machine_id"])
        response = self.call("poll", supervisor=status, revision=revision, choice=not paused,
                             gate="owner-paused" if paused else "owner-logged-on")
        for offer in response.pop("offers"):
            self.service_offer(offer, start=not paused and response["ready"])
        return response


def owner_choice(manager, payload, actor, client):
    from .member_execution_identity import set_owner_pause
    from .member_comsol_discovery import discover_comsol
    from .member_client_compute import _preferences
    from .member_contribute_native import install
    with manager.mutations, storage._exclusive(manager.root):
        state = manager.read()
        manager._scope(state, client=client, actor_id=actor)
        action = payload.get("action")
        if (not state.get("self_registration") or state["phase"] != "registered"
                or state["actor_id"] != actor or payload.get("accepted") is not True
                or payload.get("contribution_id") != state["root_uuid"]
                or payload.get("machine_id") != state["machine_id"]
                or payload.get("revision") != state["revision"]
                or action not in ("install", "resume", "pause")):
            raise HTTPException(409, "请刷新后核对原电脑和登录账号。")
        if action == "install" and not state.get("pull_identity"):
            if state.get("legacy_registration") and payload.get("resume_original") is not True:
                raise HTTPException(409, "请在原机明确确认重新贡献。")
            channel = OwnerChannel(manager, state, client)
            prefs = _preferences(payload.get("preferences", {}))
            if state.get("choice_preferences") and prefs != state["choice_preferences"]:
                raise HTTPException(409, "请沿上次的资源设置继续。")
            observed = channel.call("inspect")
            require(observed["runtime_sha"] == APPROVED)
            if (prefs["max_memory_mb"] + prefs["memory_reserve_mb"] > observed["max_memory_mb"]
                    or prefs["memory_reserve_mb"] < 4096 or prefs["max_cpus"] > observed["total_cpus"]):
                raise HTTPException(409, "请降低计算内存和线程上限，给本机至少保留 4 GiB 内存。")
            found = discover_comsol()
            response = channel.call("prepare", runtime_sha=APPROVED, accepted=True, preferences=prefs,
                                    comsol_root=found["comsol_root"], resume_original=bool(state.get("legacy_registration")))
            require(response["runtime"]["sha"] == APPROVED and observed["runtime_version"] == response["runtime_version"])
            expected = hashlib.sha256(json.dumps(prefs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            require(expected == response["consent_sha256"])
            state = manager.save(state, choice_preferences=prefs, comsol_root=found["comsol_root"],
                                 task_start=state.get("task_start") or datetime.now(timezone.utc).isoformat(timespec="seconds"))
            archive = channel.base / "sealed.zip"
            channel.download(archive, response["runtime"], "runtime")
            identity = install(state, response, archive, channel.base)
            state = manager.save(state, pull_identity=identity, runtime_version=response["runtime_version"],
                                 work_root=identity["worker_root"], paused=True)
        if not state.get("pull_identity"):
            raise HTTPException(409, "请先在本机完成安装。")
        paused = action == "pause"
        set_owner_pause(state["pull_identity"], paused)
        state = manager.save(state, paused=paused, choice_revision=state.get("choice_revision", 0) + 1)
        manager.pull_status = {"phase":"paused" if paused else "connecting"}
        manager.pull_wake.set()
        return manager.present(state, actor_id=actor)


def run_channel(manager, broker, stopped):
    """One loop per installed member app. The sealed supervisor owns all native processes."""
    while not stopped.is_set():
        manager.pull_wake.clear()
        delay = 15
        try:
            state = manager.read()
            if state.get("pull_identity") and state.get("choice_revision"):
                with broker.lock:
                    client = broker.client()
                channel = OwnerChannel(manager, state, client)
                reply = channel.tick()
                if manager.read()["revision"] == state["revision"]:
                    manager.pull_status = {**reply, "phase": "paused" if state["paused"] else
                        "running" if reply["running"] else "ready" if reply["ready"] else "waiting",
                        "checked_at":datetime.now(timezone.utc).isoformat()}
                delay = 5 if not state["paused"] or reply["running"] else 30
        except Exception as exc:
            # Preserve the identity, active run, and partial files on all interruptions.
            code = getattr(exc, "reason_code", None)
            phase = ("login" if isinstance(exc, RcnApiError) and exc.status in (401, 403)
                     else "starting" if isinstance(exc, FileNotFoundError)
                     else "disk" if code == "member_disk_reserve" or str(exc) == "member_disk_reserve"
                     else "unconfirmed")
            manager.pull_status = {"phase":phase, "checked_at":datetime.now(timezone.utc).isoformat()}
            delay = 10
        manager.pull_wake.wait(delay)
