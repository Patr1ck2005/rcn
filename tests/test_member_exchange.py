"""No external network, live identity or privileged tasks required."""
import base64
from hashlib import sha256
import pytest
from research_compute_network.member_exchange import CHUNK, append, relative, store, read, write


@pytest.mark.parametrize("path", ["../other", "C:/data", "/abs", r"one\two", "a//b", "AUX",
                                  "NUL.txt", "file. ", ":", "a/../b", "file:stream"])
def test_confined(path):
    with pytest.raises(ValueError):
        relative(path)


def test_resume_same_bytes_only(tmp_path):
    data = b"a" * CHUNK + b"returned"
    info = {"size":len(data),"sha":sha256(data).hexdigest()}
    output = tmp_path / "fixed"
    first = base64.b64encode(data[:CHUNK])
    assert append(output, info, 0, first) == CHUNK
    assert append(output, info, 0, first) == CHUNK
    with pytest.raises(ValueError):
        append(output, info, 0, base64.b64encode(b"x"*CHUNK))
    assert not output.exists()
    assert append(output, info, CHUNK, base64.b64encode(data[CHUNK:])) == len(data)
    assert output.read_bytes() == data
    with pytest.raises(ValueError):
        write(output, b"other")


def test_checksum_and_free_space(tmp_path,monkeypatch):
    import shutil
    from types import SimpleNamespace
    output = tmp_path / "fixed"
    info = {"size":3,"sha":"3"*64}
    with pytest.raises(ValueError,match="hash_mismatch"):
        append(output,info,0,base64.b64encode(b"bad"))
    monkeypatch.setattr(shutil,"disk_usage",lambda p: SimpleNamespace(free=10*1024**3))
    with pytest.raises(ValueError,match="disk_reserve"):
        append(output,info,0,base64.b64encode(b"bad"))
    assert not output.exists()


def test_owner_must_confirm_legacy_resume(tmp_path):
    from research_compute_network.member_client_compute import ContributionManager
    from research_compute_network.member_contribute import owner_choice
    from types import SimpleNamespace
    from fastapi import HTTPException
    manager = ContributionManager(tmp_path)
    client = SimpleNamespace(base_url="https://group.example")
    s = manager.save(manager.read(), actor_id="one", center_url=client.base_url,
                     phase="registered", machine_id="example", legacy_registration=True, self_registration=True)
    body = dict(accepted=True, machine_id="example", contribution_id=s["root_uuid"],
                action="install",revision=s["revision"])
    with pytest.raises(HTTPException) as err:
        owner_choice(manager,body,"one",client)
    assert err.value.status_code == 409
    with pytest.raises(PermissionError):
        owner_choice(manager,body,"two",client)
    assert manager.read()==s
