"""Member-owned registration on the real ASGI routes, with isolated state only."""
import json
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from research_compute_network.api import create_app
from research_compute_network.member_client_compute import ContributionManager
from research_compute_network.member_enrollment import self_device_ids
from research_compute_network.member_registration import _read_bytes
from research_compute_network.models import UserAccount, UserRole, MachineMode
from research_compute_network.repository import MachineCredentialRow, MachineRow, EventRow, EnrollmentRow

ORIGIN = "https://group.example"


@pytest.fixture
def group(tmp_path, monkeypatch):
    home = tmp_path / "group"
    home.mkdir()
    (home / "member-ingress.json").write_text(json.dumps({"schema_version": 1,
        "enabled": True, "public_url": ORIGIN, "group_name": "Example"}))
    monkeypatch.setenv("RCN_HOME", str(home))
    app = create_app(database_url=f"sqlite:///{(home / 'app.db').as_posix()}", allow_local_trusted=False)
    service = app.state.service
    actors = {}
    for person in ("one", "two"):
        service.create_user(UserAccount(user_id=person, display_name="member", roles={UserRole.MEMBER}), actor_id="test")
        actors[person] = {"Authorization": "Bearer " + service.issue_token(person, actor_id="test").token}
    actors["agent"] = {"Authorization": "Bearer " + service.issue_token("one", actor_id="test", agent=True).token}
    return TestClient(app, base_url=ORIGIN), service.repository, actors


def body(device, person="one"):
    import secrets
    return dict(accept_registration=True, enrollment_id=self_device_ids(person, device)[0],
        enrollment_code=secrets.token_urlsafe(32), device_credential=secrets.token_urlsafe(32),
        facts=dict(hostname="member-pc", total_cpus=8, total_memory_mb=16384, package_version="0.1"))


def rows(repo, model):
    with repo._session() as session:
        return list(session.scalars(select(model)))


def test_self_only_concurrent_and_rollback(group):
    client, repo, actors = group
    device = uuid4().hex
    route = "/v1/me/computers/" + device
    data = body(device)
    def send(value, person="one"):
        return client.put(route, headers=actors[person], json=value)
    assert client.put(route, json=data).status_code == 401
    assert send(data, "agent").status_code == 403
    assert client.get(route, headers=actors["agent"]).status_code == 403
    assert send(data, "two").status_code == 409
    assert client.put(route, headers=actors["one"], content="{}").status_code == 415
    assert client.put(route, headers={**actors["one"], "Content-Type": "application/json"},
                      content=b"x"*16385).status_code == 413
    for extra in ({"owner_user_id": "two"}, {"machine_id": "existing"}, {"roles": ["admin"]},
                  {"accept_registration": False}, {"accept_registration": 1}, {"max_cpus": 48}):
        r = send({**data, **extra})
        assert r.status_code == 422 and data["device_credential"] not in r.text
    assert send({**data, "device_credential": data["enrollment_code"]}).status_code == 409
    assert rows(repo, MachineRow) == [] and rows(repo, EnrollmentRow) == []
    with ThreadPoolExecutor(3) as pool:
        replies = list(pool.map(send, [data] * 3))
    assert [r.status_code for r in replies] == [200]*3, [r.text[:200] for r in replies]
    first = replies[0].json()
    assert all(r.json() == first for r in replies)
    assert first["owner_user_id"] == "one" and first["grants_execution"] is False
    assert send(body(device)).status_code == 409
    assert send(data, "two").status_code == 409
    assert len(rows(repo, MachineRow)) == len(rows(repo, MachineCredentialRow)) == 1
    assert repo.get_user("one").roles == {UserRole.MEMBER}
    other = uuid4().hex
    r = client.put("/v1/me/computers/" + other, headers=actors["one"], json=body(other))
    assert r.status_code == 200 and r.json()["machine_id"] != first["machine_id"]
    assert repo.get_policy(first["machine_id"]).owner_mode == MachineMode.PAUSED
    assert repo.get_machine_execution_config(first["machine_id"]) is None
    assert client.get(route, headers=actors["two"]).status_code == 404
    status = client.get(route, headers=actors["one"])
    assert status.status_code == 200 and status.json()["owner_mode"] == "paused"
    assert status.json()["enabled"] is False and status.json()["execution_configured"] is False
    assert client.get(route).status_code == 401
    events = [e for e in rows(repo, EventRow) if e.event_type == "member.registered"]
    assert len(events) == 2
    rendered = json.dumps([first, events[0].payload, rows(repo, EnrollmentRow)[0].payload])
    for secret in (data["device_credential"], data["enrollment_code"]):
        assert secret not in rendered
    for path in ("/v1/admin/member-invitations", "/v1/member-enrollment/exchange"):
        assert client.post(path, json={}, headers=actors["one"]).status_code == 404


def test_member_journal_lost_response_and_resume(group, tmp_path):
    client, repo, actors = group
    class Center:
        base_url = ORIGIN
        calls = 0
        def _request(self, method, path, value):
            response = client.request(method, path, headers=actors["one"], json=value)
            assert response.status_code == 200, response.text[:180]
            self.calls += 1
            if self.calls == 1:
                raise OSError("lost reply")
            return response.json()
    center = Center()
    local = tmp_path / "client"
    manager = ContributionManager(local)
    request = dict(accepted=True, contribution_id=manager.read()["root_uuid"])
    with pytest.raises(ValueError):
        manager.add_own_computer({**request, "accepted": False}, client=center, actor_id="one")
    with pytest.raises(OSError):
        manager.add_own_computer(request, client=center, actor_id="one")
    token = manager.root / "registration" / "machine-token"
    original = _read_bytes(token)
    manager = ContributionManager(local)
    with pytest.raises(PermissionError):
        manager.add_own_computer(request, client=center, actor_id="two")
    ret = manager.add_own_computer(request, client=center, actor_id="one")
    assert ret["phase"] == "registered" and ret["paused"] and not ret["configured"]
    assert not ret["admission"]["grants_execution"]
    assert original.strip().decode() not in json.dumps(ret)
    assert manager.add_own_computer(request, client=center, actor_id="one") == ret
    assert len(rows(repo, MachineRow)) == 1 and _read_bytes(token) == original


def test_legacy_identity_preserved(group, tmp_path):
    from fastapi import HTTPException
    manager = ContributionManager(tmp_path / "member")
    (tmp_path / "machine.json").write_text("{}")
    request = dict(accepted=True, contribution_id=manager.read()["root_uuid"])
    with pytest.raises(HTTPException) as error:
        manager.add_own_computer(request, client=type("Client", (), {"base_url": ORIGIN})(), actor_id="one")
    assert error.value.status_code == 409
    assert not rows(group[1], MachineRow)


def test_browser_to_center_without_owner_role(group, tmp_path):
    from research_compute_network.member_client import create_member_app
    client, repo, actors = group
    me = {"actor_id": "one", "roles": ["member"]}
    class Credentials:
        def load(self):
            return {"center_url": ORIGIN, "token": "fixture", "actor": me}
    class API:
        base_url = ORIGIN
        def __init__(self, *args, **kwargs): pass
        def current_actor(self): return me
        def _request(self, method, path, value=None):
            result = client.request(method, path, headers=actors["one"], json=value)
            assert result.status_code == 200, result.text[:160]
            return result.json()
    root = tmp_path / "client"
    for attempt in range(2):
        app = create_member_app(state_root=root, credential_store=Credentials(), api_factory=API)
        with TestClient(app) as browser:
            route = "/local/v1/contribution/computer"
            assert browser.put(route, json={}).status_code == 403
            browser.get("/local/v1/capabilities")
            current = browser.get("/local/v1/contribution").json()
            if attempt:
                assert current["registration_status"] == "pending_environment"
                assert current["machine_id"] == mid
            request = dict(accepted=True, contribution_id=current["contribution_id"])
            assert browser.put(route, json=request, headers={"Origin": "https://external.example"}).status_code == 403
            response = browser.put(route, json=request)
            assert response.status_code == 200, response.text[:160]
            result = response.json()
            mid = result["machine_id"]
            assert result["self_registration"] and result["paused"]
            assert not {"device_credential","enrollment_code","machine_token_file"}.intersection(result)
    assert len(rows(repo, MachineRow)) == 1


def original_machine(group, monkeypatch):
    import hashlib
    import psutil
    from research_compute_network.models import MachineExecutionConfig

    client, repo, actors = group
    device = uuid4().hex
    result = client.put("/v1/me/computers/" + device, headers=actors["one"], json=body(device))
    assert result.status_code == 200, result.text[:160]
    mid = result.json()["machine_id"]
    identity = str(uuid4())
    repo.put_machine_execution_config(MachineExecutionConfig(machine_id=mid, enabled=False,
        root_uuid=identity, target_concurrent_units=0, pinned_host_key="test-only",
        coordinator_host="center.example", tunnel_task_name="RCN-Member-Example-Reverse"))
    monkeypatch.setattr(psutil, "net_connections", lambda **kw: [])
    return mid, identity, {"machine_id": mid, "root_sha256": hashlib.sha256(identity.encode()).hexdigest()}


def test_recovery_verifies_original_owner_machine_and_root_without_writes(group, monkeypatch):
    import hashlib
    client, repo, actors = group
    mid, identity, proof = original_machine(group, monkeypatch)
    before = repo.get_policy_revision(mid)
    old = repo.get_machine_execution_config(mid)
    path = "/v1/me/computers/recover"
    def request(value, who="one"):
        return client.post(path, headers=actors[who], json=value)
    assert client.post(path, json=proof).status_code == 401
    assert request(proof, "agent").status_code == 403
    assert request(proof, "two").status_code == 409
    assert request({**proof, "root_sha256": "0"*64}).status_code == 409
    assert request({**proof, "machine_id": "unknown"}).status_code == 409
    for unsafe in ({"owner_user_id": "two"}, {"enabled": True}, {"hostname": "other"},
                   {"machine_id": "../invalid"}, {"root_sha256": identity}):
        assert request({**proof, **unsafe}).status_code == 422
    for _ in range(2):
        response = request(proof)
        assert response.status_code == 200 and "no-store" in response.headers["cache-control"]
        assert all(v not in response.text for v in (identity, proof["root_sha256"], "center.example", "test-only"))
        result = response.json()
        assert result["machine_id"] == mid and result["owner_mode"] == "paused"
        assert not result["grants_execution"] and not result["enabled"]
        assert result["return_status"]["listener"] == "absent"
        assert result["return_status"]["binding"] == hashlib.sha256(
            b"rcn-member-example-reverse\ncenter.example\n22\n2222").hexdigest()
    assert len(rows(repo, MachineRow)) == len(rows(repo, MachineCredentialRow)) == 1
    assert repo.get_machine_execution_config(mid) == old and repo.get_policy_revision(mid) == before
    credential = repo.list_machine_credentials(mid)[0]
    repo.put_machine_credential(credential.model_copy(update={"active": False}))
    assert request(proof).status_code == 409


def test_find_computer_then_restore_existing_link_only_by_owner_click(group, tmp_path, monkeypatch):
    from research_compute_network.member_client import create_member_app
    from research_compute_network import member_legacy_recovery as recovery
    import psutil
    from types import SimpleNamespace
    client, repo, actors = group
    mid, identity, proof = original_machine(group, monkeypatch)
    owner = {"actor_id": "one", "roles": ["member"]}
    class Login:
        def load(self):
            return {"center_url": ORIGIN, "token": "fixture", "actor": owner}
    class API:
        base_url = ORIGIN
        def __init__(self, *args, **kwargs): pass
        def current_actor(self): return owner
        def _request(self, method, path, value=None):
            assert (method, path, value) == ("POST", "/v1/me/computers/recover", proof)
            result = client.request(method, path, headers=actors["one"], json=value)
            assert result.status_code == 200
            return result.json()

    worker = tmp_path / "worker"
    worker.mkdir()
    config = tmp_path / "machine.json"
    marker = worker / ".rcn-root.json"
    config.write_text(json.dumps({"machine_id": mid, "coordinator_host": "retired.example",
        "remote_root": str(worker), "root_uuid": identity}), "utf8")
    marker.write_text(json.dumps({"machine_id": mid, "root_uuid": identity}), "utf8")
    original = config.read_bytes(), marker.read_bytes()
    monkeypatch.setattr(recovery, "_worker_root", lambda raw: worker if raw == str(worker) else None)
    calls = []
    monkeypatch.setattr(recovery, "restore", lambda home, binding: calls.append(binding))
    for phase in ("match", "reopen"):
        app = create_member_app(state_root=tmp_path / "client", credential_store=Login(), api_factory=API)
        with TestClient(app) as browser:
            base = "/local/v1/contribution"
            browser.get("/local/v1/capabilities")
            current = browser.get(base).json()
            req = dict(accepted=True, contribution_id=current["contribution_id"])
            if phase == "match":
                assert current["legacy_available"]
                assert browser.put(base + "/computer", json=req).status_code == 409
            else:
                assert current["machine_id"] == mid and current["paused"] and calls == []
            req.update(recover_original=True)
            response = browser.put(base + "/computer", json=req)
            assert response.status_code == 200, response.text[:200]
            value = response.json()
            assert value["legacy_registration"] and value["machine_id"] == mid
            assert value["can_restore_link"] and value["registration_status"] == "paused"
            assert all(x not in response.text for x in ("binding", "retired.example", identity, proof["root_sha256"]))
            assert not calls
            if phase == "reopen":
                link = dict(accepted=True, contribution_id=current["contribution_id"], machine_id=mid)
                path = base + "/restore-link"
                assert browser.post(path, json=link, headers={"Origin": "https://bad.example"}).status_code == 403
                for extra in ({"accepted": False}, {"machine_id": "other"}, {"command": "other"}):
                    assert browser.post(path, json={**link, **extra}).status_code == 409
                assert not calls
                assert browser.post(path, json=link).json()["link_requested"] is True
                listener = SimpleNamespace(status=psutil.CONN_LISTEN,
                    laddr=SimpleNamespace(port=2222, ip="127.0.0.1"))
                monkeypatch.setattr(psutil, "net_connections", lambda **kw: [listener])
                active = browser.post(path, json=link).json()
                assert active["listener"] == "observed" and not active["can_restore_link"]
                assert not active["link_requested"] and len(calls) == 1
                assert active["paused"] and not active["admission"]["grants_execution"]
    assert original == (config.read_bytes(), marker.read_bytes())
    assert len(rows(repo, MachineRow)) == len(rows(repo, MachineCredentialRow)) == 1
    assert repo.get_policy(mid).owner_mode == MachineMode.PAUSED
    assert not repo.get_machine_execution_config(mid).enabled


@pytest.mark.parametrize("unsafe", [r"\\server\share", r"C:relative", r"D:\data\..\other",
                                     r"\\?\D:\test", "relative", "C:\\data:stream", "D:\\"])
def test_recovery_refuses_unsafe_paths(unsafe):
    from research_compute_network.member_legacy_recovery import _worker_root
    with pytest.raises(ValueError):
        _worker_root(unsafe)
