"""Proxmark device discovery helpers and client configuration.

Pure helpers: no subprocess calls. Probing devices with a pm3 client lives in
connection.py.

Config file (optional), ~/.config/pm3-mcp/config.json or $PM3_MCP_CONFIG:

    {
      "clients": {"pm3": "/usr/local/bin/pm3", "pm5": "/path/to/pm5/client"},
      "dictionaries": {"mifare": "/abs/mfc_keys.dic", "iclass": "/abs/iclass_keys.dic"}
    }

Both sections are optional. Each Proxmark model needs a client built from a
source tree matching its firmware; without "clients", the single client found
on PATH is used. "dictionaries" is passed to the key tools as -f.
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
CONFIG_SECTIONS = ("clients", "dictionaries")
DICTIONARY_FAMILIES = ("mifare", "iclass", "iclass_elite")
# The path is spliced into the pm3 -c command string: whitespace splits the
# argument, ';' chains a second client command, and a quote at the start of an
# argument switches the parser into quote mode. All rejected.
_UNSAFE_PATH = re.compile(r"[\s;\"']")
# The client copies -f into a FILE_PATH_SIZE (1000) buffer and silently drops
# values that do not fit.
_MAX_PATH_BYTES = 999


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


def _read_config() -> dict | None:
    """Return the parsed config, or None when no config file exists."""
    path = _config_path()
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ConfigError(f"invalid pm3-mcp config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"invalid pm3-mcp config {path}: top level must be an object")
    unknown = sorted(set(data) - set(CONFIG_SECTIONS))
    if unknown:
        raise ConfigError(f"unknown section(s) {unknown} in {path}; expected {CONFIG_SECTIONS}")
    return data


def _section(data: dict, name: str) -> dict:
    section = data.get(name, {})
    if not isinstance(section, dict):
        raise ConfigError(f"invalid pm3-mcp config {_config_path()}: '{name}' must be an object")
    return section


def load_clients(fallback: str | None) -> dict[str, str]:
    """Return model -> client path, in config order.

    Without a config file or a "clients" section, returns {"default": fallback},
    or {} when no fallback client exists.
    """
    data = _read_config()
    clients = _section(data, "clients") if data else {}
    if not clients:
        return {"default": fallback} if fallback else {}

    path = _config_path()
    for model, client in clients.items():
        if model not in KNOWN_MODELS:
            raise ConfigError(f"unknown model '{model}' in {path}; expected one of {KNOWN_MODELS}")
        if not isinstance(client, str) or not os.access(client, os.X_OK) or not Path(client).is_file():
            raise ConfigError(f"client for '{model}' is not an executable file: {client}")
    return dict(clients)


def load_dictionaries() -> dict[str, str]:
    """Return tag family -> dictionary file passed to the key tools as -f.

    "mifare" adds to the client's hardcoded default keys. "iclass" replaces the
    stock iclass_default_keys.dic and "iclass_elite" the stock
    iclass_elite_keys.dic (used for --elite checks).
    """
    data = _read_config()
    dictionaries = _section(data, "dictionaries") if data else {}
    path = _config_path()
    for family, dic in dictionaries.items():
        if family not in DICTIONARY_FAMILIES:
            raise ConfigError(
                f"unknown dictionary family '{family}' in {path}; expected one of {DICTIONARY_FAMILIES}"
            )
        if not isinstance(dic, str) or not Path(dic).is_absolute():
            raise ConfigError(f"dictionary for '{family}' must be an absolute path: {dic}")
        if not dic.endswith(".dic"):
            raise ConfigError(
                f"dictionary for '{family}' must end in .dic (the client appends it otherwise): {dic}"
            )
        if len(dic.encode()) > _MAX_PATH_BYTES:
            raise ConfigError(f"dictionary path for '{family}' is too long for the client: {dic}")
        if _UNSAFE_PATH.search(dic):
            raise ConfigError(f"dictionary path for '{family}' contains whitespace, quotes or ';': {dic}")
        if not Path(dic).is_file() or not os.access(dic, os.R_OK):
            raise ConfigError(f"dictionary for '{family}' is not a readable file: {dic}")
    return dict(dictionaries)


def dictionary_key_count(path: str) -> int:
    """Number of key lines in a .dic file (blank lines and # comments excluded)."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        return sum(1 for line in fh if line.strip() and not line.lstrip().startswith("#"))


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
