"""Tests for PM3 connection management.

Mocks subprocess.run, shutil.which, and glob.glob -- no hardware needed.
"""

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from pm3_mcp.connection import ConnectionManager, _find_pm3, _sanitize_name


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_completed_process(stdout="", stderr="", returncode=0):
    proc = MagicMock(spec=subprocess.CompletedProcess)
    proc.stdout = stdout.encode("utf-8") if isinstance(stdout, str) else stdout
    proc.stderr = stderr.encode("utf-8") if isinstance(stderr, str) else stderr
    proc.returncode = returncode
    return proc


def _hw_status_success():
    return _make_completed_process(stdout="[#] Memory\n[#] mode... fpga\n")


def _hw_status_failure():
    return _make_completed_process(stdout="", stderr="error", returncode=1)


# ---------------------------------------------------------------------------
# TestConnect
# ---------------------------------------------------------------------------

class TestConnect:
    """Session creation and engagement folder setup."""

    @patch("pm3_mcp.connection.glob.glob", return_value=["/dev/ttyACM0"])
    @patch("pm3_mcp.connection.subprocess.run", return_value=_hw_status_success())
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_connect_creates_session(self, _which, _run, _glob, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("test-device", port="/dev/ttyACM0")

        assert sid is not None
        session = mgr.get(sid)
        assert session is not None
        assert session["port"] == "/dev/ttyACM0"

    @patch("pm3_mcp.connection.glob.glob", return_value=["/dev/ttyACM0"])
    @patch("pm3_mcp.connection.subprocess.run", return_value=_hw_status_success())
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_connect_creates_engagement_folder(self, _which, _run, _glob, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("test-device", port="/dev/ttyACM0")

        session = mgr.get(sid)
        eng_path = Path(session["engagement_path"])
        assert eng_path.exists()
        assert (eng_path / "logs").is_dir()
        assert (eng_path / "artifacts").is_dir()
        assert (eng_path / "config.json").is_file()

    @patch("pm3_mcp.connection.glob.glob", return_value=["/dev/ttyACM0"])
    @patch("pm3_mcp.connection.subprocess.run", return_value=_hw_status_success())
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_folder_name_follows_convention(self, _which, _run, _glob, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("my-tag", port="/dev/ttyACM0")

        session = mgr.get(sid)
        folder = Path(session["engagement_path"]).name
        # DD-MM-YYYY-HH-MM_PM3_<name>
        assert "_PM3_my-tag" in folder
        # Starts with date pattern
        parts = folder.split("_PM3_")
        assert len(parts) == 2
        date_part = parts[0]
        # Should have 5 hyphen-separated numeric groups
        assert len(date_part.split("-")) == 5

    @patch("pm3_mcp.connection.subprocess.run", return_value=_hw_status_success())
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_name_sanitized(self, _which, _run, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("bad name!@#$%", port="/dev/ttyACM0")

        session = mgr.get(sid)
        folder = Path(session["engagement_path"]).name
        assert "_PM3_badname" in folder

    @patch("pm3_mcp.connection.Path.is_file", return_value=False)
    @patch("pm3_mcp.connection.shutil.which", return_value=None)
    def test_pm3_not_on_path_raises(self, _which, _is_file, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        with pytest.raises(DeviceSelectionError, match="pm3 client not found"):
            mgr.connect("test", port="/dev/ttyACM0")

    @patch("pm3_mcp.connection.subprocess.run", return_value=_hw_status_failure())
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_pm3_not_responding_raises(self, _which, _run, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        with pytest.raises(DeviceSelectionError):
            mgr.connect("test", port="/dev/ttyACM0")


# ---------------------------------------------------------------------------
# TestDisconnect
# ---------------------------------------------------------------------------

class TestDisconnect:
    """Session removal."""

    @patch("pm3_mcp.connection.subprocess.run", return_value=_hw_status_success())
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_disconnect_removes_session(self, _which, _run, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("test", port="/dev/ttyACM0")
        assert sid is not None

        mgr.disconnect(sid)
        assert mgr.get(sid) is None

    def test_disconnect_nonexistent_raises_keyerror(self, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        with pytest.raises(KeyError):
            mgr.disconnect("nonexistent")


# ---------------------------------------------------------------------------
# TestRunCommand
# ---------------------------------------------------------------------------

class TestRunCommand:
    """Command execution and logging."""

    @patch("pm3_mcp.connection.subprocess.run")
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_run_command_correct_args(self, _which, mock_run, engagements_dir):
        # First call: hw status validation; second call: the actual command
        mock_run.side_effect = [
            _hw_status_success(),
            _make_completed_process(stdout="[+] Done\n"),
        ]
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("test", port="/dev/ttyACM0")

        result = mgr.run_command(sid, "hf search")
        assert result["success"] is True
        assert "Done" in result["output"]

        # Verify the second call used correct args
        call_args = mock_run.call_args_list[1]
        cmd = call_args[0][0]
        assert cmd == ["/usr/bin/pm3", "-p", "/dev/ttyACM0", "-c", "hf search", "--incognito"]

    @patch("pm3_mcp.connection.subprocess.run")
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_run_command_logs_to_jsonl(self, _which, mock_run, engagements_dir):
        mock_run.side_effect = [
            _hw_status_success(),
            _make_completed_process(stdout="[+] Result\n"),
        ]
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("test", port="/dev/ttyACM0")

        mgr.run_command(sid, "hw status")

        session = mgr.get(sid)
        log_path = Path(session["engagement_path"]) / "logs" / "pm3-commands.jsonl"
        assert log_path.exists()

        lines = log_path.read_text().strip().splitlines()
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["command"] == "hw status"
        assert entry["success"] is True
        assert "timestamp" in entry

    @patch("pm3_mcp.connection.subprocess.run")
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_run_command_timeout_returns_error(self, _which, mock_run, engagements_dir):
        mock_run.side_effect = [
            _hw_status_success(),
            subprocess.TimeoutExpired(cmd="pm3", timeout=30),
        ]
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("test", port="/dev/ttyACM0")

        result = mgr.run_command(sid, "hf mf dump")
        assert result["success"] is False
        assert result["error"] == "timeout"

    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_run_command_nonexistent_session_raises_keyerror(self, _which, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        with pytest.raises(KeyError):
            mgr.run_command("nonexistent", "hw status")


# ---------------------------------------------------------------------------
# Standalone helpers
# ---------------------------------------------------------------------------

class TestSanitizeName:
    def test_strips_special_chars(self):
        assert _sanitize_name("hello world!@#") == "helloworld"

    def test_preserves_hyphens_underscores(self):
        assert _sanitize_name("my-tag_v2") == "my-tag_v2"

    def test_empty_returns_unnamed(self):
        assert _sanitize_name("!!!") == "unnamed"


class TestFindPm3:
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/local/bin/pm3")
    def test_finds_via_which(self, _which):
        assert _find_pm3() == "/usr/local/bin/pm3"

    @patch("pm3_mcp.connection.Path.is_file", return_value=True)
    @patch("pm3_mcp.connection.shutil.which", return_value=None)
    def test_finds_via_fallback(self, _which, _is_file):
        result = _find_pm3()
        assert result is not None

    @patch("pm3_mcp.connection.Path.is_file", return_value=False)
    @patch("pm3_mcp.connection.shutil.which", return_value=None)
    def test_not_found(self, _which, _is_file):
        assert _find_pm3() is None


# ---------------------------------------------------------------------------
# TestRunSniff
# ---------------------------------------------------------------------------

class TestRunSniff:
    """Popen-based sniff command execution."""

    @patch("pm3_mcp.connection._run_raw")
    @patch("pm3_mcp.connection.subprocess.Popen")
    @patch("pm3_mcp.connection.subprocess.run", return_value=_hw_status_success())
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_run_sniff_starts_and_completes(self, _which, mock_run, mock_popen, mock_raw, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("test", port="/dev/ttyACM0")

        proc_mock = MagicMock()
        proc_mock.poll.side_effect = [None, None, 0]
        proc_mock.returncode = 0
        proc_mock.pid = 12345
        proc_mock.stdout.read.return_value = b"[+] Sniff complete\n"
        proc_mock.stderr.read.return_value = b""
        mock_popen.return_value = proc_mock

        mock_raw.return_value = {"success": True, "output": "", "returncode": 0}

        result = mgr.run_sniff(sid, "hf 14a sniff")
        assert result["success"] is True
        assert "Sniff complete" in result["output"]
        assert result["returncode"] == 0

        mock_popen.assert_called_once()
        cmd = mock_popen.call_args[0][0]
        assert cmd == ["/usr/bin/pm3", "-p", "/dev/ttyACM0", "-c", "hf 14a sniff", "--incognito"]

    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_run_sniff_nonexistent_session(self, _which, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        with pytest.raises(KeyError):
            mgr.run_sniff("nonexistent", "hf 14a sniff")

    @patch("pm3_mcp.connection._run_raw")
    @patch("pm3_mcp.connection.subprocess.Popen")
    @patch("pm3_mcp.connection.subprocess.run", return_value=_hw_status_success())
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_run_sniff_terminates_on_timeout(
        self, _which, _mock_run, mock_popen, mock_raw, engagements_dir,
    ):
        """If the user never presses the PM3 button, the sniff must time out
        and terminate the subprocess rather than polling forever."""
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("test", port="/dev/ttyACM0")

        proc_mock = MagicMock()
        proc_mock.poll.return_value = None  # never exits on its own
        proc_mock.returncode = None
        proc_mock.pid = 12345
        proc_mock.stdout.read.return_value = b""
        proc_mock.stderr.read.return_value = b""
        # Make proc.wait(timeout=5) return a return code (simulate clean terminate)
        proc_mock.wait.return_value = 0

        def _on_terminate():
            proc_mock.returncode = -15  # SIGTERM

        proc_mock.terminate.side_effect = _on_terminate
        mock_popen.return_value = proc_mock
        mock_raw.return_value = {"success": True, "output": "", "returncode": 0}

        result = mgr.run_sniff(sid, "hf 14a sniff", timeout=1)

        proc_mock.terminate.assert_called_once()
        assert result["success"] is False
        assert "timed out" in result.get("error", "")

    @patch("pm3_mcp.connection._run_raw")
    @patch("pm3_mcp.connection.subprocess.Popen")
    @patch("pm3_mcp.connection.subprocess.run", return_value=_hw_status_success())
    @patch("pm3_mcp.connection.shutil.which", return_value="/usr/bin/pm3")
    def test_run_sniff_flush_stale_trace(self, _which, mock_run, mock_popen, mock_raw, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("test", port="/dev/ttyACM0")

        # Reset mock_raw call list after connect (connect does not call _run_raw
        # because we patched subprocess.run directly for hw status)
        mock_raw.reset_mock()

        proc_mock = MagicMock()
        proc_mock.poll.return_value = 0
        proc_mock.returncode = 0
        proc_mock.pid = 12345
        proc_mock.stdout.read.return_value = b""
        proc_mock.stderr.read.return_value = b""
        mock_popen.return_value = proc_mock

        mock_raw.return_value = {"success": True, "output": "", "returncode": 0}

        mgr.run_sniff(sid, "hf 14a sniff")

        # Verify trace save was called before Popen
        assert mock_raw.call_count >= 1
        first_call_args = mock_raw.call_args_list[0]
        assert "trace save" in first_call_args[0][2]
        assert mock_popen.called


# ---------------------------------------------------------------------------
# TestProbe: per-client probing and the serial-keyed client cache
# ---------------------------------------------------------------------------

from conftest import load_fixture  # noqa: E402


@pytest.fixture
def two_clients(tmp_path, monkeypatch):
    """Config with a pm3 client (A) and a pm5 client (B), both executable."""
    paths = {}
    for model in ("pm3", "pm5"):
        exe = tmp_path / f"client-{model}"
        exe.write_text("#!/bin/sh\n")
        exe.chmod(0o755)
        paths[model] = str(exe)
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"clients": paths}))
    monkeypatch.setenv("PM3_MCP_CONFIG", str(cfg))
    return paths


def _bench(responses):
    """subprocess.run side effect: (client, port) -> CompletedProcess."""
    def run(cmd, **_kwargs):
        return responses[(cmd[0], cmd[2])]
    return run


def _ok(fixture):
    return _make_completed_process(stdout=load_fixture(fixture))


def _mismatch(fixture):
    return _make_completed_process(stdout=load_fixture(fixture), returncode=1)


class TestProbe:
    def test_probe_picks_client_that_talks(self, two_clients, engagements_dir):
        a, b = two_clients["pm3"], two_clients["pm5"]
        responses = {
            (a, "/dev/ttyACM0"): _mismatch("mismatch_old_client_on_pm5.txt"),
            (b, "/dev/ttyACM0"): _ok("pm5_hw_version.txt"),
        }
        with patch("pm3_mcp.connection.subprocess.run", side_effect=_bench(responses)):
            info = ConnectionManager(engagements_dir).probe("/dev/ttyACM0", "SER5")
        assert (info.model, info.client, info.error) == ("pm5", b, None)
        assert info.firmware["os"].startswith("Iceman/master/v4.21611-1911-g23ce7229a")

    def test_probe_no_client_reports_capabilities_reason(self, two_clients, engagements_dir):
        a, b = two_clients["pm3"], two_clients["pm5"]
        responses = {
            (a, "/dev/ttyACM1"): _mismatch("mismatch_new_client_on_pm3.txt"),
            (b, "/dev/ttyACM1"): _mismatch("mismatch_new_client_on_pm3.txt"),
        }
        with patch("pm3_mcp.connection.subprocess.run", side_effect=_bench(responses)):
            info = ConnectionManager(engagements_dir).probe("/dev/ttyACM1", "SER3")
        assert info.model is None
        assert "Capabilities structure version" in info.error

    def test_probe_keeps_capabilities_reason_over_later_failure(self, two_clients, engagements_dir):
        a, b = two_clients["pm3"], two_clients["pm5"]

        def run(cmd, **_kwargs):
            if cmd[0] == a:
                return _mismatch("mismatch_new_client_on_pm3.txt")
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)

        with patch("pm3_mcp.connection.subprocess.run", side_effect=run):
            info = ConnectionManager(engagements_dir).probe("/dev/ttyACM1", "SER3")
        assert "Capabilities structure version" in info.error

    def test_cache_keyed_by_serial_survives_port_change(self, two_clients, engagements_dir):
        a, b = two_clients["pm3"], two_clients["pm5"]
        responses = {
            (a, "/dev/ttyACM0"): _mismatch("mismatch_old_client_on_pm5.txt"),
            (b, "/dev/ttyACM0"): _ok("pm5_hw_version.txt"),
            (b, "/dev/ttyACM3"): _ok("pm5_hw_version.txt"),
        }
        mgr = ConnectionManager(engagements_dir)
        with patch("pm3_mcp.connection.subprocess.run", side_effect=_bench(responses)) as run:
            mgr.probe("/dev/ttyACM0", "SER5")
            run.reset_mock()
            info = mgr.probe("/dev/ttyACM3", "SER5")
        assert run.call_count == 1
        assert run.call_args[0][0][:3] == [b, "-p", "/dev/ttyACM3"]
        assert info.model == "pm5"

    def test_list_devices_returns_one_entry_per_proxmark_port(self, two_clients, engagements_dir):
        a, b = two_clients["pm3"], two_clients["pm5"]
        responses = {
            (a, "/dev/ttyACM0"): _mismatch("mismatch_old_client_on_pm5.txt"),
            (b, "/dev/ttyACM0"): _ok("pm5_hw_version.txt"),
            (a, "/dev/ttyACM1"): _ok("pm3_hw_version.txt"),
            (b, "/dev/ttyACM1"): _mismatch("mismatch_new_client_on_pm3.txt"),
        }
        ports = {"/dev/ttyACM0": "SER5", "/dev/ttyACM1": "SER3"}
        with patch("pm3_mcp.devices.proxmark_ports", return_value=ports), \
             patch("pm3_mcp.connection.subprocess.run", side_effect=_bench(responses)):
            found = ConnectionManager(engagements_dir).list_devices()
        assert [(d.port, d.serial, d.model) for d in found] == [
            ("/dev/ttyACM0", "SER5", "pm5"),
            ("/dev/ttyACM1", "SER3", "pm3"),
        ]


# ---------------------------------------------------------------------------
# TestConnectResolution: model/port selection and the per-session client
# ---------------------------------------------------------------------------

from pm3_mcp.devices import ClientMismatchError, DeviceSelectionError  # noqa: E402


@pytest.fixture
def bench(two_clients):
    """PM5 on ttyACM0, PM3 on ttyACM1, each answering only its own client."""
    a, b = two_clients["pm3"], two_clients["pm5"]
    responses = {
        (a, "/dev/ttyACM0"): _mismatch("mismatch_old_client_on_pm5.txt"),
        (b, "/dev/ttyACM0"): _ok("pm5_hw_version.txt"),
        (a, "/dev/ttyACM1"): _ok("pm3_hw_version.txt"),
        (b, "/dev/ttyACM1"): _mismatch("mismatch_new_client_on_pm3.txt"),
    }
    ports = {"/dev/ttyACM0": "SER5", "/dev/ttyACM1": "SER3"}
    with patch("pm3_mcp.devices.proxmark_ports", return_value=ports), \
         patch("pm3_mcp.connection.subprocess.run", side_effect=_bench(responses)) as run:
        yield {"run": run, "responses": responses, "pm3": a, "pm5": b}


class TestConnectResolution:
    def test_connect_two_devices_no_selector_raises_with_list(self, bench, engagements_dir):
        with pytest.raises(DeviceSelectionError) as exc:
            ConnectionManager(engagements_dir).connect("t")
        assert len(exc.value.devices) == 2
        assert "model" in str(exc.value) and "port" in str(exc.value)

    def test_connect_model_selects_pm5(self, bench, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("t", model="pm5")
        session = mgr.get(sid)
        assert (session["model"], session["port"], session["serial"]) == ("pm5", "/dev/ttyACM0", "SER5")

    def test_connect_port_model_conflict_raises(self, bench, engagements_dir):
        with pytest.raises(DeviceSelectionError, match="pm3"):
            ConnectionManager(engagements_dir).connect("t", port="/dev/ttyACM1", model="pm5")

    def test_connect_no_working_device_raises_with_reason(self, bench, engagements_dir):
        bench["responses"][(bench["pm5"], "/dev/ttyACM0")] = _mismatch("mismatch_old_client_on_pm5.txt")
        bench["responses"][(bench["pm3"], "/dev/ttyACM1")] = _mismatch("mismatch_new_client_on_pm3.txt")
        with pytest.raises(DeviceSelectionError, match="Capabilities structure version"):
            ConnectionManager(engagements_dir).connect("t")

    @patch("pm3_mcp.connection.subprocess.Popen")
    def test_session_commands_use_session_client(self, mock_popen, bench, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("t", model="pm5")
        bench["responses"][(bench["pm5"], "/dev/ttyACM0")] = _make_completed_process(stdout="ok")
        mgr.run_command(sid, "hf search")
        assert bench["run"].call_args[0][0][0] == bench["pm5"]

        proc = MagicMock()
        proc.poll.return_value = 0
        proc.returncode = 0
        proc.stdout.read.return_value = b""
        proc.stderr.read.return_value = b""
        mock_popen.return_value = proc
        mgr.run_sniff(sid, "hf 14a sniff")
        assert mock_popen.call_args[0][0][0] == bench["pm5"]

    def test_capabilities_error_raises_and_drops_cache(self, bench, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("t", model="pm5")
        bench["responses"][(bench["pm5"], "/dev/ttyACM0")] = _mismatch("mismatch_old_client_on_pm5.txt")
        with pytest.raises(ClientMismatchError, match="Capabilities structure version.*reconnect"):
            mgr.run_command(sid, "hf search")
        assert "SER5" not in mgr._client_cache
        log = Path(mgr.get(sid)["engagement_path"]) / "logs" / "pm3-commands.jsonl"
        assert json.loads(log.read_text().splitlines()[-1])["command"] == "hf search"

    @patch("pm3_mcp.connection.subprocess.Popen")
    def test_sniff_capabilities_error_raises_and_drops_cache(self, mock_popen, bench, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("t", model="pm5")
        bench["responses"][(bench["pm5"], "/dev/ttyACM0")] = _mismatch("mismatch_old_client_on_pm5.txt")
        proc = MagicMock()
        proc.poll.return_value = 1
        proc.returncode = 1
        proc.stdout.read.return_value = load_fixture("mismatch_old_client_on_pm5.txt").encode()
        proc.stderr.read.return_value = b""
        mock_popen.return_value = proc
        with pytest.raises(ClientMismatchError):
            mgr.run_sniff(sid, "hf 14a sniff")
        assert "SER5" not in mgr._client_cache

    def test_connect_explicit_non_proxmark_port_refused(self, bench, tmp_path, monkeypatch, engagements_dir):
        by_id = tmp_path / "by-id-present"
        by_id.mkdir()
        monkeypatch.setattr("pm3_mcp.devices.SERIAL_BY_ID", by_id)
        with pytest.raises(DeviceSelectionError, match="not a Proxmark"):
            ConnectionManager(engagements_dir).connect("t", port="/dev/ttyACM7")
        assert all(c[0][0][2] != "/dev/ttyACM7" for c in bench["run"].call_args_list)

    def test_engagement_config_records_hardware(self, bench, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("t", model="pm5")
        cfg = json.loads((Path(mgr.get(sid)["engagement_path"]) / "config.json").read_text())
        assert (cfg["model"], cfg["serial"]) == ("pm5", "SER5")
        assert cfg["firmware"]["os"].startswith("Iceman/master/v4.21611-1911-g23ce7229a")


# ---------------------------------------------------------------------------
# TestClientFileIsolation: client output must land in the engagement folder,
# never in the operator's save paths from ~/.proxmark3/preferences.json.
# ---------------------------------------------------------------------------

class TestClientFileIsolation:
    def test_session_command_writes_into_artifacts(self, bench, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("t", model="pm5")
        bench["responses"][(bench["pm5"], "/dev/ttyACM0")] = _make_completed_process(stdout="ok")
        mgr.run_command(sid, "hf mf autopwn")
        argv, kwargs = bench["run"].call_args[0][0], bench["run"].call_args[1]
        artifacts = str(mgr.get_artifacts_path(sid))
        assert "--incognito" in argv
        assert kwargs["cwd"] == artifacts
        assert kwargs["env"]["HOME"] == artifacts

    def test_probe_does_not_load_user_prefs(self, bench, engagements_dir):
        ConnectionManager(engagements_dir).probe("/dev/ttyACM0", "SER5")
        assert all("--incognito" in c[0][0] for c in bench["run"].call_args_list)

    @patch("pm3_mcp.connection.subprocess.Popen")
    def test_sniff_writes_into_artifacts(self, mock_popen, bench, engagements_dir):
        mgr = ConnectionManager(engagements_dir)
        sid = mgr.connect("t", model="pm5")
        bench["responses"][(bench["pm5"], "/dev/ttyACM0")] = _make_completed_process(stdout="ok")
        proc = MagicMock()
        proc.poll.return_value = 0
        proc.returncode = 0
        proc.stdout.read.return_value = b""
        proc.stderr.read.return_value = b""
        mock_popen.return_value = proc
        mgr.run_sniff(sid, "hf 14a sniff")
        argv, kwargs = mock_popen.call_args[0][0], mock_popen.call_args[1]
        artifacts = str(mgr.get_artifacts_path(sid))
        assert "--incognito" in argv
        assert kwargs["cwd"] == artifacts
        assert kwargs["env"]["HOME"] == artifacts


class TestTimeoutKeepsPartialOutput:
    def test_timeout_returns_what_the_client_printed(self):
        from pm3_mcp.connection import _run_raw
        exc = subprocess.TimeoutExpired(cmd="pm3", timeout=30, output=b"[+] Target sector   0 key type A\n", stderr=b"")
        with patch("pm3_mcp.connection.subprocess.run", side_effect=exc):
            result = _run_raw("/usr/bin/pm3", "/dev/ttyACM0", "hf mf autopwn", timeout=30)
        assert result["error"] == "timeout"
        assert result["success"] is False
        assert "Target sector   0" in result["output"]
