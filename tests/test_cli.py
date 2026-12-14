"""CLI: enroll stores a 0600 token; listen guards its inputs."""
from __future__ import annotations

import os
import stat

import pytest

from test_panel_client import _Stub
from zagros_builder.cli import main


@pytest.fixture()
def stub():
    server = _Stub()
    yield server
    server.close()


def test_enroll_saves_token_0600_without_printing_it(stub, tmp_path,
                                                     capsys):
    stub.routes[("POST",
                 "/api/zagros/builder/workers/register")] = (
        200, {"api_token": "SECRET-API-TOKEN", "status": "active"})
    token_file = tmp_path / "w.token"
    code = main(["enroll", "--panel-url", stub.url, "--worker-id", "w-1",
                 "--register-token", "reg", "--token-file", str(token_file)])
    assert code == 0
    assert token_file.read_text() == "SECRET-API-TOKEN\n"
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    out = capsys.readouterr().out
    assert "SECRET-API-TOKEN" not in out
    assert "w-1" in out


def test_enroll_failure_returns_1(stub, tmp_path):
    stub.routes[("POST",
                 "/api/zagros/builder/workers/register")] = (
        401, {"detail": {"error": "worker_authentication_failed",
                         "message": "bad"}})
    code = main(["enroll", "--panel-url", stub.url, "--worker-id", "w-1",
                 "--register-token", "bad",
                 "--token-file", str(tmp_path / "w.token")])
    assert code == 1


def test_listen_refuses_missing_and_loose_token_files(tmp_path):
    missing = tmp_path / "nope.token"
    assert main(["listen", "--panel-url", "http://x", "--worker-id",
                 "w", "--token-file", str(missing), "--redis-url",
                 "redis://x/0", "--labels", "linux"]) == 1
    loose = tmp_path / "loose.token"
    loose.write_text("t")
    os.chmod(loose, 0o644)
    with pytest.raises(SystemExit) as exit:
        main(["listen", "--panel-url", "http://x", "--worker-id", "w",
              "--token-file", str(loose), "--redis-url", "redis://x/0",
              "--labels", "linux"])
    assert exit.value.code == 2


def test_help_exits_zero():
    with pytest.raises(SystemExit) as exit:
        main(["--help"])
    assert exit.value.code == 0


# ------------------------------------------------------------------ #
# #20 finding 3: the worker must speak the panel's JSON serializer
# ------------------------------------------------------------------ #
#: The worker container has no environment injection: the setting is
#: read from /code/.env (mounted read-only). Point that at a missing
#: path for the isolated cases so a real /code/.env cannot leak in.
@pytest.fixture()
def no_env_file(monkeypatch, tmp_path):
    monkeypatch.delenv("ZAGROS_BUILD_QUEUE_SERIALIZER", raising=False)
    monkeypatch.setenv("ZAGROS_ENV_FILE", str(tmp_path / "absent.env"))
    return tmp_path / "absent.env"


def test_build_queue_serializer_defaults_to_json(no_env_file):
    from zagros_builder import cli

    assert cli._serializer_name() == "json"
    json_module = pytest.importorskip("rq.serializers")
    assert cli._queue_serializer() is json_module.JSONSerializer


@pytest.mark.parametrize("value", ["json", "JSON", "1", "true", "yes", ""])
def test_jsonish_values_select_json(no_env_file, monkeypatch, value):
    from zagros_builder import cli

    monkeypatch.setenv("ZAGROS_BUILD_QUEUE_SERIALIZER", value)
    assert cli._serializer_name() == "json"
    assert cli._queue_serializer() is not None


@pytest.mark.parametrize("value", ["pickle", "0", "false", "no", "off"])
def test_pickle_is_an_explicit_opt_out(no_env_file, monkeypatch, value):
    from zagros_builder import cli

    monkeypatch.setenv("ZAGROS_BUILD_QUEUE_SERIALIZER", value)
    assert cli._serializer_name() == "pickle"
    # None = RQ's own default (pickle)
    assert cli._queue_serializer() is None


def test_serializer_is_read_from_the_mounted_env_file(monkeypatch,
                                                       tmp_path):
    """Compose mounts the panel's .env at /code/.env without injecting it
    into the container environment; the worker must honour it anyway."""
    from zagros_builder import cli

    env_file = tmp_path / ".env"
    env_file.write_text("# config\nUVICORN_PORT=8000\n"
                        'ZAGROS_BUILD_QUEUE_SERIALIZER="pickle"\n',
                        encoding="utf-8")
    monkeypatch.delenv("ZAGROS_BUILD_QUEUE_SERIALIZER", raising=False)
    monkeypatch.setenv("ZAGROS_ENV_FILE", str(env_file))
    assert cli._serializer_name() == "pickle"


def test_process_env_wins_over_the_env_file(monkeypatch, tmp_path):
    from zagros_builder import cli

    env_file = tmp_path / ".env"
    env_file.write_text("ZAGROS_BUILD_QUEUE_SERIALIZER=pickle\n",
                        encoding="utf-8")
    monkeypatch.setenv("ZAGROS_ENV_FILE", str(env_file))
    monkeypatch.setenv("ZAGROS_BUILD_QUEUE_SERIALIZER", "json")
    assert cli._serializer_name() == "json"
    monkeypatch.setenv("ZAGROS_BUILD_QUEUE_SERIALIZER", "pickle")
    assert cli._serializer_name() == "pickle"


class _FakeRedisConnection:
    def ping(self):
        return True


def _fake_rq(monkeypatch):
    """Replace rq's Queue/Worker with recorders; patch redis.from_url."""
    pytest.importorskip("rq")
    redis = pytest.importorskip("redis")
    import rq

    seen: dict[str, object] = {"queues": [], "workers": []}

    class FakeQueue:
        def __init__(self, name, connection=None, **kwargs):
            self.name = name
            seen["queues"].append({"name": name, "kwargs": kwargs})

    class FakeWorker:
        def __init__(self, queues, **kwargs):
            seen["workers"].append({"queues": list(queues), "kwargs": kwargs})

        def work(self, burst=False):
            seen["burst"] = burst

    monkeypatch.setattr(rq, "Queue", FakeQueue)
    monkeypatch.setattr(rq, "Worker", FakeWorker)
    monkeypatch.setattr(rq, "SimpleWorker", FakeWorker)
    monkeypatch.setattr(
        redis.Redis, "from_url",
        classmethod(lambda cls, url: _FakeRedisConnection()))
    return seen


def _listen_args(tmp_path, *extra):
    token = tmp_path / "w.token"
    token.write_text("t")
    os.chmod(token, 0o600)
    return ["listen", "--panel-url", "http://x", "--worker-id", "w",
            "--token-file", str(token),
            "--redis-url", "redis://x/0", "--labels", "linux", *extra]


def test_listen_uses_the_json_serializer_by_default(no_env_file,
                                                    monkeypatch, tmp_path):
    """Default mode: queues and the worker carry JSONSerializer, so a
    JSON job enqueued by the panel deserializes on the worker."""
    from rq.serializers import JSONSerializer

    seen = _fake_rq(monkeypatch)
    assert main(_listen_args(tmp_path, "--burst")) == 0
    assert seen["queues"][0]["kwargs"].get("serializer") is JSONSerializer
    worker = seen["workers"][0]
    assert worker["kwargs"].get("serializer") is JSONSerializer
    assert worker["kwargs"]["name"] == "zagros-builder-w"
    assert seen["burst"] is True


def test_listen_pickle_opt_out_uses_rq_default(no_env_file, monkeypatch,
                                               tmp_path):
    """Explicit pickle opt-out: no serializer kwarg anywhere (RQ default)."""
    monkeypatch.setenv("ZAGROS_BUILD_QUEUE_SERIALIZER", "pickle")
    seen = _fake_rq(monkeypatch)
    assert main(_listen_args(tmp_path)) == 0
    assert "serializer" not in seen["queues"][0]["kwargs"]
    assert "serializer" not in seen["workers"][0]["kwargs"]
    assert seen["burst"] is False


def test_listen_reads_the_serializer_from_the_mounted_env_file(
        monkeypatch, tmp_path):
    """The compose worker container only mounts the panel .env — the
    pickle opt-out written there must reach the worker."""
    from rq.serializers import JSONSerializer

    env_file = tmp_path / ".env"
    env_file.write_text("ZAGROS_BUILD_QUEUE_SERIALIZER=pickle\n",
                        encoding="utf-8")
    monkeypatch.delenv("ZAGROS_BUILD_QUEUE_SERIALIZER", raising=False)
    monkeypatch.setenv("ZAGROS_ENV_FILE", str(env_file))
    seen = _fake_rq(monkeypatch)
    assert main(_listen_args(tmp_path)) == 0
    assert "serializer" not in seen["queues"][0]["kwargs"]
    assert "serializer" not in seen["workers"][0]["kwargs"]

    # and without the opt-out line the file selects JSON
    env_file.write_text("ZAGROS_BUILD_QUEUE_SERIALIZER=json\n",
                        encoding="utf-8")
    seen = _fake_rq(monkeypatch)
    assert main(_listen_args(tmp_path)) == 0
    assert seen["queues"][0]["kwargs"].get("serializer") is JSONSerializer
