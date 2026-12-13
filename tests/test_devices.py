"""Tests for devices.py: client config loading and Proxmark discovery."""

import json
from unittest.mock import patch

import pytest

from pm3_mcp import devices
from pm3_mcp.devices import ConfigError, DeviceInfo, load_clients, proxmark_ports


def _exe(path):
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return str(path)


def _write_config(tmp_path, monkeypatch, data):
    cfg = tmp_path / "config.json"
    cfg.write_text(data if isinstance(data, str) else json.dumps(data))
    monkeypatch.setenv("PM3_MCP_CONFIG", str(cfg))
    return cfg


class TestLoadClients:
    def test_missing_file_uses_fallback(self):
        assert load_clients("/usr/bin/pm3") == {"default": "/usr/bin/pm3"}

    def test_missing_file_and_no_fallback_is_empty(self):
        assert load_clients(None) == {}

    def test_reads_models_in_order(self, tmp_path, monkeypatch):
        pm5 = _exe(tmp_path / "pm5client")
        pm3 = _exe(tmp_path / "pm3client")
        _write_config(tmp_path, monkeypatch, {"clients": {"pm5": pm5, "pm3": pm3}})
        assert list(load_clients("/usr/bin/pm3").items()) == [("pm5", pm5), ("pm3", pm3)]

    def test_invalid_json_raises_config_error(self, tmp_path, monkeypatch):
        _write_config(tmp_path, monkeypatch, "{not json")
        with pytest.raises(ConfigError):
            load_clients(None)

    def test_unknown_model_raises_config_error(self, tmp_path, monkeypatch):
        _write_config(tmp_path, monkeypatch, {"clients": {"pm4": _exe(tmp_path / "c")}})
        with pytest.raises(ConfigError, match="pm4"):
            load_clients(None)

    def test_non_executable_path_raises_config_error(self, tmp_path, monkeypatch):
        plain = tmp_path / "notexec"
        plain.write_text("")
        _write_config(tmp_path, monkeypatch, {"clients": {"pm3": str(plain)}})
        with pytest.raises(ConfigError, match=str(plain)):
            load_clients(None)


class TestProxmarkPorts:
    def test_candidates_skip_non_proxmark_by_id_entries(self, tmp_path, monkeypatch):
        dev = tmp_path / "dev"
        dev.mkdir()
        by_id = dev / "by-id"
        by_id.mkdir()
        for name, target in [
            ("usb-proxmark.org_proxmark3_iceman__AAA-if00", "ttyACM0"),
            ("usb-Bus_Pirate_6-if00", "ttyACM1"),
            ("usb-Korad-if00", "ttyACM2"),
        ]:
            (dev / target).touch()
            (by_id / name).symlink_to(dev / target)
        monkeypatch.setattr(devices, "SERIAL_BY_ID", by_id)
        assert proxmark_ports() == {str(dev / "ttyACM0"): "proxmark.org_proxmark3_iceman__AAA"}

    @patch("pm3_mcp.devices.glob.glob", return_value=["/dev/ttyACM1", "/dev/ttyACM0"])
    def test_no_by_id_falls_back_to_glob(self, _glob):
        assert proxmark_ports() == {"/dev/ttyACM0": None, "/dev/ttyACM1": None}


class TestDeviceInfo:
    def test_to_dict_has_exact_keys(self):
        d = DeviceInfo(port="/dev/ttyACM0", serial=None, model="pm3",
                       client="/usr/bin/pm3", firmware=None, error=None).to_dict()
        assert set(d) == {"port", "serial", "model", "client", "firmware", "error"}
