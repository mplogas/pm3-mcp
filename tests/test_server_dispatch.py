"""Dispatch tests for pm3-mcp.

Verifies that server.py call_tool correctly routes every tool name to the
corresponding tools.tool_* function without TypeError or missing arguments.
Tool functions are patched to AsyncMock so this tests ONLY the dispatch
routing and argument unpacking, not tool logic.
"""

import json

import pytest
from unittest.mock import patch, MagicMock, AsyncMock
from mcp.types import TextContent

from pm3_mcp import server, tools

TOOL_ARGS = {
    "connect": {"engagement_name": "test", "model": "pm5"},
    "list_devices": {},
    "disconnect": {"session_id": "t"},
    "hw_status": {"session_id": "t"},
    "detect_tag": {"session_id": "t"},
    "hf_info": {"session_id": "t"},
    "lf_info": {"session_id": "t"},
    "read_block": {"session_id": "t", "block_num": 0},
    "dump_tag": {"session_id": "t", "tag_type": "mf1k"},
    "autopwn": {"session_id": "t", "use_dictionary": False},
    "darkside": {"session_id": "t"},
    "nested": {
        "session_id": "t",
        "known_key": "FFFFFFFFFFFF",
        "target_sector": 1,
    },
    "hardnested": {
        "session_id": "t",
        "known_key": "FFFFFFFFFFFF",
        "target_sector": 1,
    },
    "chk_keys": {"session_id": "t", "use_dictionary": False},
    "desfire_info": {"session_id": "t"},
    "desfire_apps": {"session_id": "t"},
    "desfire_files": {"session_id": "t", "aid": "000357"},
    "iclass_info": {"session_id": "t"},
    "iclass_rdbl": {"session_id": "t", "block_num": 0},
    "iso15693_info": {"session_id": "t"},
    "iso15693_rdbl": {"session_id": "t", "block_num": 0},
    "iclass_dump": {"session_id": "t"},
    "iso15693_dump": {"session_id": "t"},
    "iclass_chk": {"session_id": "t", "use_dictionary": False},
    "iclass_loclass": {"session_id": "t"},
    "mf_wrbl": {
        "session_id": "t",
        "block_num": 4,
        "key": "FFFFFFFFFFFF",
        "data": "00000000000000000000000000000000",
        "_confirmed": True,
    },
    "mf_restore": {
        "session_id": "t",
        "dump_file": "/tmp/dump.bin",
        "_confirmed": True,
    },
    "iclass_wrbl": {
        "session_id": "t",
        "block_num": 7,
        "key": "AFA785A7DAB33E",
        "data": "0000000000000000",
        "_confirmed": True,
    },
    "iso15693_wrbl": {
        "session_id": "t",
        "block_num": 0,
        "data": "DEADBEEF",
        "_confirmed": True,
    },
    "sniff_start": {"session_id": "t", "protocol": "14a"},
    "sniff_stop": {"session_id": "t", "protocol": "14a"},
}


@pytest.fixture(autouse=True)
def _mock_globals():
    """Patch module-level globals and all tool functions."""
    patches = [
        patch.object(server, "connection_manager", MagicMock()),
    ]
    for name in dir(tools):
        if name.startswith("tool_"):
            patches.append(
                patch.object(
                    tools, name, new_callable=AsyncMock, return_value={"ok": True}
                )
            )
    for p in patches:
        p.start()
    yield
    patch.stopall()


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name,args", TOOL_ARGS.items())
async def test_dispatch(tool_name, args):
    """call_tool should route {tool_name} without crashing."""
    result = await server.call_tool(tool_name, args)
    assert len(result) == 1
    assert isinstance(result[0], TextContent)
    data = json.loads(result[0].text)
    assert "Unknown tool" not in data.get("error", "")


async def test_unknown_tool():
    """Unknown tool names raise ValueError from classify_tool."""
    with pytest.raises(ValueError, match="Unknown tool"):
        await server.call_tool("nonexistent_tool", {})


def test_every_tool_definition_has_a_tier_and_vice_versa():
    from pm3_mcp.safety import _TOOL_TIERS
    assert {t.name for t in server.TOOL_DEFINITIONS} == set(_TOOL_TIERS)


def test_connect_schema_offers_model_enum():
    connect = next(t for t in server.TOOL_DEFINITIONS if t.name == "connect")
    assert connect.inputSchema["properties"]["model"]["enum"] == ["pm3", "pm5"]


class TestAnnotatePm5:
    def _session(self, model):
        server.connection_manager.get.return_value = {"model": model}

    def test_pm5_nested_gets_experimental_and_note(self):
        self._session("pm5")
        out = server._annotate_pm5("nested", {"session_id": "s"}, {"keys": []})
        assert out["experimental"] is True
        assert "#3709" in out["pm5_note"]

    def test_pm5_sniff_note_names_sniff_fix(self):
        self._session("pm5")
        out = server._annotate_pm5("sniff_stop", {"session_id": "s"}, {"trace": []})
        assert "#3917" in out["pm5_note"]

    def test_pm5_hw_status_experimental_without_note(self):
        self._session("pm5")
        out = server._annotate_pm5("hw_status", {"session_id": "s"}, {"fpga_image": "x"})
        assert out["experimental"] is True
        assert "pm5_note" not in out

    def test_pm3_result_unchanged(self):
        self._session("pm3")
        assert server._annotate_pm5("nested", {"session_id": "s"}, {"keys": []}) == {"keys": []}

    def test_unknown_session_unchanged(self):
        server.connection_manager.get.return_value = None
        assert server._annotate_pm5("nested", {"session_id": "x"}, {"error": "e"}) == {"error": "e"}

    def test_no_session_argument_unchanged(self):
        assert server._annotate_pm5("list_devices", {}, {"devices": []}) == {"devices": []}


@pytest.mark.parametrize("tool", ["chk_keys", "autopwn", "iclass_chk"])
def test_key_tools_offer_use_dictionary(tool):
    definition = next(t for t in server.TOOL_DEFINITIONS if t.name == tool)
    prop = definition.inputSchema["properties"]["use_dictionary"]
    assert prop["type"] == "boolean" and prop["default"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["chk_keys", "autopwn", "iclass_chk"])
async def test_dispatch_forwards_use_dictionary(tool):
    await server.call_tool(tool, {"session_id": "t", "use_dictionary": False})
    assert getattr(tools, f"tool_{tool}").call_args.kwargs["use_dictionary"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["chk_keys", "autopwn", "iclass_chk"])
async def test_dispatch_defaults_use_dictionary_to_true(tool):
    # A regression to .get("use_dictionary") would pass None and make fast mode the default.
    await server.call_tool(tool, {"session_id": "t"})
    assert getattr(tools, f"tool_{tool}").call_args.kwargs["use_dictionary"] is True
