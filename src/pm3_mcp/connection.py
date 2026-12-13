"""PM3 connection management -- single owner of all subprocess calls.

This module is the ONLY place that calls subprocess.run for pm3 commands.
Tools call into ConnectionManager, never subprocess directly. Same pattern
as connection.py in ble-mcp and session.py in mitm-mcp.

Each tool invocation runs pm3 -p <port> -c "<command>" as a single-call
subprocess. No persistent pm3 process is kept alive.
"""

from __future__ import annotations

import glob
import json
import logging
import os
import re
import shutil
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pm3_mcp import devices, parsers
from pm3_mcp.devices import ClientMismatchError, DeviceInfo, DeviceSelectionError
from pm3_mcp.parsers import strip_ansi

log = logging.getLogger(__name__)


def _sanitize_name(name: str) -> str:
    """Strip everything except alphanumerics, hyphens, and underscores."""
    return re.sub(r"[^a-zA-Z0-9_-]", "", name) or "unnamed"


def _find_pm3() -> str | None:
    """Locate the pm3 binary. Returns path or None."""
    found = shutil.which("pm3")
    if found:
        return found
    for candidate in ["/usr/local/bin/pm3", "/usr/bin/pm3", "/opt/proxmark3/pm3"]:
        if Path(candidate).is_file():
            return candidate
    return None


def _client_argv(client: str, port: str, command: str) -> list[str]:
    """pm3 invocation. --incognito skips the operator's preferences, history
    and session logs, so saved files cannot be routed to the save paths in
    ~/.proxmark3/preferences.json."""
    return [client, "-p", port, "-c", command, "--incognito"]


def _client_env(home: Path | str | None) -> dict[str, str] | None:
    """Environment with HOME pointed at home. Without a prefs file the client
    saves keys, dumps and traces to $HOME; this pins them to the engagement."""
    if home is None:
        return None
    return {**os.environ, "HOME": str(home)}


def _run_raw(
    client: str,
    port: str,
    command: str,
    timeout: int = 30,
    cwd: Path | str | None = None,
) -> dict[str, Any]:
    """Run a single pm3 command with the given client binary. Returns result dict.

    cwd sets both the working directory and HOME. Under --incognito the
    client saves files without an explicit path (keys, dumps, traces) to
    $HOME, so pass the session's artifacts/ directory for any command that
    may write files. Without cwd the inherited HOME is kept.
    """
    cmd = _client_argv(client, port, command)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            cwd=str(cwd) if cwd is not None else None,
            env=_client_env(cwd),
        )
        # PM3 output can contain non-UTF8 bytes in the ascii column of hex dumps.
        # Decode with replace to avoid crashing on those.
        raw = proc.stdout.decode("utf-8", errors="replace") + proc.stderr.decode("utf-8", errors="replace")
        output = strip_ansi(raw)
        return {
            "success": proc.returncode == 0,
            "output": output,
            "returncode": proc.returncode,
        }
    except subprocess.TimeoutExpired as exc:
        # subprocess.run kills the client and attaches what it printed so far;
        # keep it so long attacks report the keys found before the deadline.
        partial = "".join(
            part.decode("utf-8", errors="replace") if isinstance(part, bytes) else part
            for part in (exc.stdout, exc.stderr)
            if part
        )
        return {"success": False, "output": strip_ansi(partial), "returncode": -1, "error": "timeout"}


class ConnectionManager:
    """Manages PM3 sessions and engagement folders.

    All subprocess usage for pm3 commands is confined to this class.
    Tools never call subprocess directly.
    """

    def __init__(self, engagements_dir: Path) -> None:
        self._engagements_dir = engagements_dir
        self._sessions: dict[str, dict[str, Any]] = {}
        # USB serial -> (client, model, firmware). Keyed by serial, not port,
        # so a replug that renumbers ttyACM ports keeps the right client.
        self._client_cache: dict[str, tuple[str, str | None, dict]] = {}

    def probe(self, port: str, serial: str | None) -> DeviceInfo:
        """Identify the Proxmark on port by trying each configured client.

        A cached client for this serial is tried first. If it no longer
        talks (device reflashed), the entry is dropped and all clients are
        tried. Raises devices.ConfigError on an invalid config file.
        """
        clients = list(dict.fromkeys(devices.load_clients(_find_pm3()).values()))
        cached = self._client_cache.get(serial) if serial else None
        if cached is not None:
            info = self._try_client(cached[0], port, serial)
            if info.error is None:
                return info
            self.forget(serial)
        if not clients:
            return DeviceInfo(port, serial, None, None, None, "pm3 client not found")
        failures = []
        for client in clients:
            info = self._try_client(client, port, serial)
            if info.error is None:
                if serial:
                    self._client_cache[serial] = (client, info.model, info.firmware)
                return info
            failures.append(info)
        # A capabilities mismatch names the real cause; prefer it over timeouts.
        return next((f for f in failures if "Capabilities" in f.error), failures[-1])

    @staticmethod
    def _try_client(client: str, port: str, serial: str | None) -> DeviceInfo:
        result = _run_raw(client, port, "hw version", timeout=10)
        output = result.get("output", "")
        if result["success"]:
            version = parsers.parse_hw_version(output)
            firmware = {k: version[k] for k in ("uc", "bootrom", "os")}
            return DeviceInfo(port, serial, version["model"], client, firmware, None)
        reason = (
            parsers.parse_comm_error(output)
            or result.get("error")
            or f"{client} exited with {result['returncode']}"
        )
        return DeviceInfo(port, serial, None, None, None, reason)

    def list_devices(self) -> list[DeviceInfo]:
        """Probe every attached Proxmark. Raises devices.ConfigError."""
        return [self.probe(port, serial) for port, serial in devices.proxmark_ports().items()]

    def forget(self, serial: str | None) -> None:
        """Drop the cached client for serial. No-op for None."""
        if serial:
            self._client_cache.pop(serial, None)

    def connect(
        self,
        engagement_name: str,
        port: str | None = None,
        engagement_path: str | None = None,
        model: str | None = None,
    ) -> str:
        """Connect to a Proxmark, create the engagement folder, return session_id.

        Selection: an explicit port wins (and must match model if both are
        given); otherwise the single attached device matching model is used.
        Raises DeviceSelectionError when no single usable device matches.
        """
        info = self._select_device(port, model)
        port = info.port
        sanitized = _sanitize_name(engagement_name)
        timestamp = datetime.now().strftime("%d-%m-%Y-%H-%M")

        if engagement_path is not None:
            resolved = Path(engagement_path).resolve()
            if not resolved.is_relative_to(self._engagements_dir.resolve()):
                raise ValueError("engagement_path must be under engagements directory")
            engagement_path = resolved / "pm3"
            engagement_path.mkdir(parents=True, exist_ok=True)
            (engagement_path / "logs").mkdir(exist_ok=True)
            (engagement_path / "artifacts").mkdir(exist_ok=True)
        else:
            folder_name = f"{timestamp}_PM3_{sanitized}"
            engagement_path = self._engagements_dir / folder_name
            counter = 1
            while engagement_path.exists():
                folder_name = f"{timestamp}_PM3_{sanitized}-{counter}"
                engagement_path = self._engagements_dir / folder_name
                counter += 1
            (engagement_path / "logs").mkdir(parents=True, exist_ok=True)
            (engagement_path / "artifacts").mkdir(parents=True, exist_ok=True)

        session_id = str(uuid.uuid4())[:8]

        config = {
            "session_id": session_id,
            "name": sanitized,
            "port": port,
            "date": timestamp,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "model": info.model,
            "serial": info.serial,
            "firmware": info.firmware,
        }
        config_path = engagement_path / "config.json"
        config_path.write_text(json.dumps(config, indent=2) + "\n")

        self._sessions[session_id] = {
            "port": port,
            "engagement_path": engagement_path,
            "client": info.client,
            "model": info.model,
            "serial": info.serial,
            "firmware": info.firmware,
        }
        log.info("Session %s on %s -> %s", session_id, port, engagement_path)
        return session_id

    def _select_device(self, port: str | None, model: str | None) -> DeviceInfo:
        if port is not None:
            resolved = str(Path(port).resolve())
            if devices.SERIAL_BY_ID.is_dir() and resolved not in devices.proxmark_ports():
                raise DeviceSelectionError(
                    f"{port} is not a Proxmark according to {devices.SERIAL_BY_ID}", self.list_devices()
                )
            info = self.probe(port, devices.serial_for_port(port))
            if info.error is not None:
                raise DeviceSelectionError(f"Proxmark on {port} is not usable: {info.error}", [info])
            if model is not None and info.model != model:
                raise DeviceSelectionError(f"{port} is a {info.model}, not a {model}", [info])
            return info

        found = self.list_devices()
        usable = [d for d in found if d.error is None and (model is None or d.model == model)]
        if len(usable) == 1:
            return usable[0]
        if usable:
            raise DeviceSelectionError(
                "multiple Proxmarks attached; pass model or port to select one", found
            )
        wanted = f" of model {model}" if model else ""
        reasons = "; ".join(f"{d.port}: {d.error or d.model}" for d in found)
        raise DeviceSelectionError(
            f"no usable Proxmark{wanted} ({reasons or 'none attached'})", found
        )

    def disconnect(self, session_id: str) -> None:
        """Remove session from tracking. Raises KeyError if not found."""
        self._sessions.pop(session_id)
        log.info("Disconnected session %s", session_id)

    def get(self, session_id: str) -> dict[str, Any] | None:
        """Get session info. Returns None if not found."""
        session = self._sessions.get(session_id)
        if session is None:
            return None
        return {
            "port": session["port"],
            "engagement_path": str(session["engagement_path"]),
            "model": session["model"],
            "serial": session["serial"],
            "client": session["client"],
            "firmware": session["firmware"],
        }

    def run_command(
        self,
        session_id: str,
        command: str,
        timeout: int = 30,
        cwd: Path | str | None = None,
    ) -> dict[str, Any]:
        """Run a pm3 command within a session.

        Raises KeyError if session_id not found.
        Returns dict with success, output, returncode (or error on timeout).
        cwd (and HOME) default to the session's artifacts/ directory, so files
        the client saves without an explicit path stay in the engagement.
        """
        session = self._sessions[session_id]
        if cwd is None:
            cwd = session["engagement_path"] / "artifacts"
        result = _run_raw(session["client"], session["port"], command, timeout=timeout, cwd=cwd)
        self._log_command(session_id, command, result)
        self._raise_on_mismatch(session, result)
        return result

    def _raise_on_mismatch(self, session: dict[str, Any], result: dict[str, Any]) -> None:
        """Raise ClientMismatchError if the session client no longer fits the firmware.

        Raising (rather than returning an error field) guarantees tools cannot
        parse the mismatch output as "no tag" or "no keys".
        """
        if result["success"]:
            return
        reason = parsers.parse_comm_error(result.get("output", ""))
        if reason and "Capabilities structure version" in reason:
            self.forget(session["serial"])
            raise ClientMismatchError(
                f"{reason}. Client/firmware mismatch, the device was likely "
                "reflashed: reconnect to re-probe."
            )

    # Hard cap on sniff duration. The user presses the PM3 button to stop,
    # but if they wander off or forget, the poll loop would never exit.
    # 600s is long enough for any realistic handshake capture.
    SNIFF_MAX_SECONDS = 600

    def run_sniff(
        self,
        session_id: str,
        command: str,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        """Run a blocking pm3 sniff command via Popen.

        The pm3 sniff commands block until the user presses the physical
        button on the Proxmark3 device. This method uses Popen and polls
        until the process exits on its own OR until timeout elapses (default
        SNIFF_MAX_SECONDS = 600s), whichever comes first.

        Raises KeyError if session_id not found.
        Returns dict with success, output, returncode. On timeout, returncode
        is -1 and an "error" field is set.
        """
        session = self._sessions[session_id]
        port = session["port"]
        artifacts = session["engagement_path"] / "artifacts"

        pm3_bin = session["client"]

        # Flush stale trace data before starting the sniff
        stale_path = str(artifacts / "trace-stale.pm3")
        _run_raw(pm3_bin, port, f"trace save -f {stale_path}", timeout=10, cwd=artifacts)

        cmd = _client_argv(pm3_bin, port, command)
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(artifacts),
            env=_client_env(artifacts),
        )

        max_seconds = timeout if timeout is not None else self.SNIFF_MAX_SECONDS
        deadline = time.monotonic() + max_seconds
        timed_out = False
        while proc.poll() is None:
            if time.monotonic() >= deadline:
                timed_out = True
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                break
            time.sleep(0.5)

        raw = proc.stdout.read().decode("utf-8", errors="replace") + proc.stderr.read().decode("utf-8", errors="replace")
        output = strip_ansi(raw)

        result: dict[str, Any] = {
            "success": proc.returncode == 0 and not timed_out,
            "output": output,
            "returncode": proc.returncode if proc.returncode is not None else -1,
        }
        if timed_out:
            result["error"] = (
                f"sniff timed out after {max_seconds}s. "
                "Press the PM3 button to stop the sniff, then call sniff_stop."
            )
        self._log_command(session_id, command, result)
        self._raise_on_mismatch(session, result)
        return result

    def get_artifacts_path(self, session_id: str) -> Path | None:
        """Return path to the artifacts directory for a session."""
        session = self._sessions.get(session_id)
        if session is None:
            return None
        return session["engagement_path"] / "artifacts"

    def _log_command(
        self,
        session_id: str,
        command: str,
        result: dict[str, Any],
    ) -> None:
        """Append command execution to the JSONL log."""
        session = self._sessions.get(session_id)
        if session is None:
            return
        log_path = session["engagement_path"] / "logs" / "pm3-commands.jsonl"
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "command": command,
            "success": result.get("success", False),
            "returncode": result.get("returncode"),
            "output_lines": len(result.get("output", "").splitlines()),
        }
        if "error" in result:
            entry["error"] = result["error"]
        with log_path.open("a") as f:
            f.write(json.dumps(entry) + "\n")
