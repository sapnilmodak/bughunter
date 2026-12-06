"""Download size limits, the local release-key pin and the archive checks of the update path (no control plane needed)."""
import io
import tarfile

import pytest

from anaveshak_agent import transport as tr
from anaveshak_agent.config import AgentConfig
from anaveshak_agent.updates import MAX_ARTIFACT, UpdateRejected, read_archive


class _Response:
    status = 200

    def __init__(self, size):
        self.size = size

    def read(self, n):
        return b"a" * min(n, self.size)


def _transport(monkeypatch, size):
    class Connection:
        def __init__(self, *a, **k):
            self.sock = type("S", (), {"settimeout": lambda self, t: None})()

        def connect(self):
            pass

        def request(self, *a, **k):
            pass

        def getresponse(self):
            return _Response(size)

        def close(self):
            pass
    monkeypatch.setattr(tr.http.client, "HTTPSConnection", Connection)
    t = tr.Transport("https://cp.example", None, "unused", max_attempts=1)
    monkeypatch.setattr(t, "_context", lambda with_cert: None)
    return t


def test_artifact_downloads_may_be_as_large_as_a_release_but_no_larger(monkeypatch):
    assert MAX_ARTIFACT == 50 * 1024 * 1024 == tr.MAX_DOWNLOAD
    t = _transport(monkeypatch, MAX_ARTIFACT)
    assert len(t.request("GET", "/artifact", signed=False, raw=True)) == MAX_ARTIFACT
    t = _transport(monkeypatch, MAX_ARTIFACT + 1)
    with pytest.raises(tr.TransportError) as e:
        t.request("GET", "/artifact", signed=False, raw=True)
    assert e.value.kind == "size"
    t = _transport(monkeypatch, tr.MAX_RESPONSE + 1)                 # ordinary API responses keep the smaller limit
    with pytest.raises(tr.TransportError) as e:
        t.request("GET", "/sync", signed=False)
    assert e.value.kind == "size"


def test_agent_and_control_plane_agree_on_the_largest_release():
    from siorf.agentfleet import updates as server
    assert server.MAX_ARTIFACT == MAX_ARTIFACT


def test_release_keys_in_the_local_configuration_are_validated_and_default_to_none(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    base = dict(control_plane_url="https://cp.example", state_dir=str(tmp_path / "s"), server_ca_file=str(ca))
    assert AgentConfig(**base).release_keys == []
    AgentConfig(**base, release_keys=["-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----\n"]).validate()
    for bad in ("-----BEGIN PUBLIC KEY-----", [1], ["not a key"]):
        with pytest.raises(ValueError):
            AgentConfig(**base, release_keys=bad).validate()


def _archive(names):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in [("anaveshak_agent/__init__.py", b'VERSION = "2.0.0"\n')] + [(n, b"x") for n in names]:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.parametrize("name", ["anaveshak_agent/..\\..\\evil.py", "anaveshak_agent/c:evil.py", "anaveshak_agent//x.py", "anaveshak_agent/./x.py", "anaveshak_agent/../x.py", "/anaveshak_agent/x.py", "other/x.py",
                                  "anaveshak_agent/__init__.py"])
def test_archive_members_that_could_escape_or_overwrite_are_refused(name):
    with pytest.raises(UpdateRejected):
        read_archive("2.0.0", _archive([name]))


def test_a_well_formed_archive_is_read_in_memory():
    assert set(read_archive("2.0.0", _archive(["anaveshak_agent/x.py"]))) == {"anaveshak_agent/__init__.py", "anaveshak_agent/x.py"}
