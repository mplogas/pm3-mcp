"""Proxmark device discovery helpers and client configuration.

Pure helpers: no subprocess calls. Probing devices with a pm3 client lives in
connection.py.

Config file (optional), ~/.config/pm3-mcp/config.json or $PM3_MCP_CONFIG:

    {"clients": {"pm3": "/usr/local/bin/pm3", "pm5": "/path/to/pm5/client"}}

Each Proxmark model needs a client built from a source tree matching its
firmware. Without a config file, the single client found on PATH is used.
"""

from __future__ import annotations

import glob
import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

CONFIG_ENV = "PM3_MCP_CONFIG"
DEFAULT_CONFIG = Path.home() / ".config" / "pm3-mcp" / "config.json"
SERIAL_BY_ID = Path("/dev/serial/by-id")
KNOWN_MODELS = ("pm3", "pm5")


class ConfigError(ValueError):
    """The pm3-mcp config file is unreadable or invalid."""


@dataclass(frozen=True)
class DeviceInfo:
    port: str
    serial: str | None
    model: str | None
    client: str | None
    firmware: dict | None
    error: str | None

    def to_dict(self) -> dict:
        return asdict(self)


class DeviceSelectionError(Exception):
    """No single Proxmark could be selected; carries what was found."""

    def __init__(self, message: str, devices: list[DeviceInfo]) -> None:
        super().__init__(message)
        self.devices = devices


class ClientMismatchError(RuntimeError):
    """The session's pm3 client no longer matches the device firmware."""


def _config_path() -> Path:
    return Path(os.environ.get(CONFIG_ENV, str(DEFAULT_CONFIG)))


def load_clients(fallback: str | None) -> dict[str, str]:
    """Return model -> client path, in config order.

    Without a config file, returns {"default": fallback}, or {} when no
    fallback client exists.
    """
    path = _config_path()
    if not path.is_file():
        return {"default": fallback} if fallback else {}
    try:
        data = json.loads(path.read_text())
        clients = data["clients"]
        if not isinstance(clients, dict):
            raise TypeError("'clients' must be an object")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ConfigError(f"invalid pm3-mcp config {path}: {exc}") from exc

    for model, client in clients.items():
        if model not in KNOWN_MODELS:
            raise ConfigError(f"unknown model '{model}' in {path}; expected one of {KNOWN_MODELS}")
        if not isinstance(client, str) or not os.access(client, os.X_OK) or not Path(client).is_file():
            raise ConfigError(f"client for '{model}' is not an executable file: {client}")
    return dict(clients)


def proxmark_ports() -> dict[str, str | None]:
    """Return resolved ttyACM path -> USB serial for attached Proxmarks.

    Uses /dev/serial/by-id so non-Proxmark serial devices (BusPirate, bench
    PSU) are never probed. Falls back to every /dev/ttyACM* with unknown
    serial when by-id is unavailable.
    """
    if not SERIAL_BY_ID.is_dir():
        return {port: None for port in sorted(glob.glob("/dev/ttyACM*"))}
    ports: dict[str, str | None] = {}
    for entry in sorted(SERIAL_BY_ID.iterdir()):
        if "proxmark" not in entry.name.lower():
            continue
        serial = re.sub(r"-if\d+$", "", entry.name.removeprefix("usb-"))
        ports[str(entry.resolve())] = serial
    return dict(sorted(ports.items()))


def serial_for_port(port: str) -> str | None:
    """Return the USB serial of the Proxmark on port, or None if unknown."""
    return proxmark_ports().get(str(Path(port).resolve()))
