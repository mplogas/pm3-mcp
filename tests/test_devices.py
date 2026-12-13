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


class TestLoadDictionaries:
    def _dic(self, tmp_path, name="custom.dic"):
        path = tmp_path / name
        path.write_text("A0A1A2A3A4A5\n")
        return str(path)

    def test_no_config_means_no_dictionaries(self):
        assert devices.load_dictionaries() == {}

    def test_reads_dictionary_per_family(self, tmp_path, monkeypatch):
        mf, ic = self._dic(tmp_path, "mf.dic"), self._dic(tmp_path, "ic.dic")
        _write_config(tmp_path, monkeypatch, {"dictionaries": {"mifare": mf, "iclass": ic}})
        assert devices.load_dictionaries() == {"mifare": mf, "iclass": ic}

    def test_unknown_family_raises(self, tmp_path, monkeypatch):
        _write_config(tmp_path, monkeypatch, {"dictionaries": {"desfire": self._dic(tmp_path)}})
        with pytest.raises(ConfigError, match="desfire"):
            devices.load_dictionaries()

    def test_missing_file_raises(self, tmp_path, monkeypatch):
        _write_config(tmp_path, monkeypatch, {"dictionaries": {"mifare": str(tmp_path / "nope.dic")}})
        with pytest.raises(ConfigError, match="nope.dic"):
            devices.load_dictionaries()

    def test_relative_path_raises(self, tmp_path, monkeypatch):
        # The client runs with cwd=artifacts/, so a relative path would resolve there.
        _write_config(tmp_path, monkeypatch, {"dictionaries": {"mifare": "custom.dic"}})
        with pytest.raises(ConfigError, match="absolute"):
            devices.load_dictionaries()

    @pytest.mark.parametrize("name", ["my keys.dic", "keys.dic;hw reset"])
    def test_path_that_would_split_the_client_command_raises(self, tmp_path, monkeypatch, name):
        # The path is spliced into the pm3 -c command string; whitespace splits
        # arguments and ';' chains a second client command.
        _write_config(tmp_path, monkeypatch, {"dictionaries": {"mifare": self._dic(tmp_path, name)}})
        with pytest.raises(ConfigError):
            devices.load_dictionaries()

    def test_dictionaries_only_config_keeps_client_fallback(self, tmp_path, monkeypatch):
        _write_config(tmp_path, monkeypatch, {"dictionaries": {"mifare": self._dic(tmp_path)}})
        assert load_clients("/usr/bin/pm3") == {"default": "/usr/bin/pm3"}


class TestDictionaryConfigStrictness:
    """Config mistakes must fail loudly; each of these used to fall back to stock keys."""

    def _dic(self, tmp_path, name="custom.dic"):
        path = tmp_path / name
        path.write_text("A0A1A2A3A4A5\n")
        return str(path)

    def test_unknown_top_level_key_raises(self, tmp_path, monkeypatch):
        _write_config(tmp_path, monkeypatch, {"dictionary": {"mifare": self._dic(tmp_path)}})
        with pytest.raises(ConfigError, match="dictionary"):
            devices.load_dictionaries()

    def test_iclass_elite_family_accepted(self, tmp_path, monkeypatch):
        elite = self._dic(tmp_path, "elite.dic")
        _write_config(tmp_path, monkeypatch, {"dictionaries": {"iclass_elite": elite}})
        assert devices.load_dictionaries() == {"iclass_elite": elite}

    def test_non_dic_suffix_raises(self, tmp_path, monkeypatch):
        # The client appends ".dic" to any other name and then fails to find it.
        _write_config(tmp_path, monkeypatch, {"dictionaries": {"mifare": self._dic(tmp_path, "keys.txt")}})
        with pytest.raises(ConfigError, match=r"\.dic"):
            devices.load_dictionaries()

    def test_path_longer_than_client_buffer_raises(self, tmp_path, monkeypatch):
        # The client silently drops -f values that do not fit FILE_PATH_SIZE (1000).
        long_path = "/" + "d" * 1000 + ".dic"
        _write_config(tmp_path, monkeypatch, {"dictionaries": {"mifare": long_path}})
        with pytest.raises(ConfigError, match="too long"):
            devices.load_dictionaries()

    def test_dictionaries_section_must_be_object(self, tmp_path, monkeypatch):
        _write_config(tmp_path, monkeypatch, {"dictionaries": ["/x.dic"]})
        with pytest.raises(ConfigError, match="dictionaries"):
            devices.load_dictionaries()
