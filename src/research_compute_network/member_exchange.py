"""Member-initiated HTTPS transfer. Only fixed inbox and manifest layouts."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
from uuid import uuid4
import zipfile

from .hashing import sha256_file
from .member_registration import _unlinked

CHUNK = 1024 * 1024
MAX = 512 * CHUNK
ROUTE = "member_https"
ENDPOINT = "/v1/me/computers/"
PROFILES = {"workbench-comsol-" + name for name in (
    "eigen-v2", "eigen-v3", "eigen-v4", "frequency-v1", "frequency-v2",
    "scan-v1", "study-v1", "study-v2")}
# Only verification metadata is distributable. No worker source or account in the client.
APPROVED = "496bb6b762718439f09f1cd495f200c6487d8ee9d8542d2c0284e7d1f3ef0726"


def require(ok, message="member_exchange_invalid"):
    if not ok:
        raise ValueError(message)


def name(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,198}", value)
            and not value.endswith(".") and not PureWindowsPath(value).is_reserved())
    return value


def relative(value):
    require(isinstance(value, str) and 1 <= len(value) <= 512)
    parts = value.split("/")
    require(len(parts) <= 16)
    for part in parts:
        require(part and not part.endswith((" ", ".")) and not re.search(r'[\\:*?"<>|\x00-\x1f]', part)
                and not PureWindowsPath(part).is_reserved())
    return Path(*parts)


def check_digest(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value))
    return value


def write(path, data, *, change=False):
    _unlinked(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(uuid4().hex + ".part")
    with temp.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    try:
        if change:
            os.replace(temp, path)
        else:
            # Windows rename is create-only. Existing bytes must be identical.
            if path.exists():
                raise FileExistsError()
            temp.rename(path)
    except FileExistsError:
        require(sha256_file(path) == hashlib.sha256(data).hexdigest(), "member_file_conflict")
        temp.unlink()


def store(path, item, **kwargs):
    write(path, json.dumps(item, ensure_ascii=True, sort_keys=True, allow_nan=False).encode(), **kwargs)


def read(path):
    _unlinked(path)
    require(path.stat().st_size <= 4 * CHUNK)
    return json.loads(path.read_bytes())


def describe(path):
    _unlinked(path)
    size = path.stat().st_size
    require(0 < size <= MAX)
    return dict(size=size, sha=sha256_file(path))


def chunk(path, offset):
    _unlinked(path)
    require(type(offset) is int and 0 <= offset < path.stat().st_size and offset % CHUNK == 0)
    with path.open("rb") as f:
        f.seek(offset)
        return base64.b64encode(f.read(CHUNK)).decode("ascii")


def append(path, info, offset, data):
    size = info["size"]
    require(type(size) is int and 0 < size <= MAX and type(offset) is int
            and 0 <= offset < size and offset % CHUNK == 0)
    sha = check_digest(info["sha"])
    raw = base64.b64decode(data, validate=True)
    require(len(raw) == min(CHUNK, size - offset))
    tmp = path.with_name(path.name + "." + sha + ".part")
    _unlinked(path)
    _unlinked(tmp)
    if path.exists():
        require(path.stat().st_size == size and sha256_file(path) == sha)
        return size
    path.parent.mkdir(parents=True, exist_ok=True)
    with tmp.open("a+b") as stream:
        old = stream.tell()
        if old == offset:
            require(shutil.disk_usage(path.parent).free > 10 * 1024**3 + size - offset, "member_disk_reserve")
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        else:
            require(old >= offset + len(raw))
            stream.seek(offset)
            require(stream.read(len(raw)) == raw)
    end = tmp.stat().st_size
    if end == size:
        if sha256_file(tmp) != sha:
            tmp.rename(tmp.with_name(uuid4().hex + ".bad"))
            raise ValueError("member_transfer_hash_mismatch")
        tmp.rename(path)
    return end


def verify_manifest(folder, identity):
    manifest = read(folder / "artifact-manifest.json")
    require(all(manifest.get(k) == identity[k] for k in ("job_id", "work_unit_id", "external_run_id",
                                                        "runtime_version")))
    paths = {"artifact-manifest.json"}
    for entry in manifest["files"]:
        rel = relative(entry["relative_path"])
        path = folder / rel
        _unlinked(path)
        require(path.is_file() and path.stat().st_size == entry["size_bytes"]
                and sha256_file(path) == check_digest(entry["sha256"]))
        paths.add(rel.as_posix())
    require(len(paths) == len(manifest["files"]) + 1 <= 2048)
    return paths


def extract_results(archive, folder, identity):
    """Never interpret a reported remote path on the center."""
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        require(len(entries) <= 2048 and sum(x.file_size for x in entries) <= MAX)
        names = set()
        for zi in entries:
            rel = relative(zi.orig_filename)
            require(zi.filename == zi.orig_filename and zi.filename.casefold() not in names
                    and (zi.external_attr >> 16) & 0o170000 in (0, 0o100000))
            names.add(zi.filename.casefold())
            dest = folder / rel
            _unlinked(dest)
            dest.parent.mkdir(parents=True, exist_ok=True)
            with z.open(zi) as f, dest.open("xb") as out:
                shutil.copyfileobj(f, out)
    require(verify_manifest(folder, identity) == {i.filename for i in entries})
