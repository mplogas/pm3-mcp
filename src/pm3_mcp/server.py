"""PM3 MCP server -- stdio transport.

Registers all tools from tools.py with the MCP SDK and runs the
server. Claude Code spawns this process and communicates over stdin/stdout.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent

from pm3_mcp.safety import classify_tool, SafetyTier
from pm3_mcp.connection import ConnectionManager
from pm3_mcp import tools

logger = logging.getLogger("pm3-mcp")

# Engagements dir: env var overrides, fallback to package root.
# In standalone mode: defaults to <repo>/engagements/
# When submoduled: parent repo sets PIDEV_ENGAGEMENTS_DIR via .mcp.json env.
_PACKAGE_ROOT = Path(__file__).resolve().parents[2]
ENGAGEMENTS_DIR = Path(
    os.environ.get("PIDEV_ENGAGEMENTS_DIR", str(_PACKAGE_ROOT / "engagements"))
)

app = Server("pm3-mcp")
connection_manager = ConnectionManager(engagements_dir=ENGAGEMENTS_DIR)


# Duration class convention (consistent across pidev-sec tool MCPs):
#   instant    -- <1 s wall clock, foregroundable always
#   fast       -- 1-10 s, foregroundable
#   slow       -- 10 s-2 min, background-dispatch recommended
#   very-slow  -- >2 min, background-dispatch effectively required

# Areas where PM5 firmware fixes are still landing upstream (Iceman). Attached
# to PM5 results so a firmware artifact is not mistaken for a tag property.
_PM5_SNIFF_NOTE = (
    "PM5 hf sniff sample handling is under active upstream repair (Iceman PR #3917). "
    "Truncated or empty traces may be a firmware artifact."
)
_PM5_NESTED_NOTE = (
    "PM5 weak-PRNG nested recovery is under active upstream repair (Iceman PR #3709). "
    "A failed key recovery may be a firmware artifact; cross-check on a PM3."
)
PM5_NOTES: dict[str, str] = {
    "sniff_start": _PM5_SNIFF_NOTE,
    "sniff_stop": _PM5_SNIFF_NOTE,
    "nested": _PM5_NESTED_NOTE,
    "autopwn": _PM5_NESTED_NOTE,
}

TOOL_DEFINITIONS = [
    Tool(
        name="list_devices",
        description=(
            "List attached Proxmarks (PM3, PM5) with port, USB serial, model, firmware, "
            "and the pm3 client that talks to each, or the reason none does. "
            "[read-only] [Duration: fast (~1-2 s per Proxmark port).]"
        ),
        inputSchema={"type": "object", "properties": {}},
    ),
    Tool(
        name="connect",
        description=(
            "Connect to a Proxmark3 or Proxmark5 and create an engagement folder. "
            "Returns a session_id for subsequent calls. With several Proxmarks "
            "attached, pass model or port; otherwise the call fails and lists them. "
            "PM5 support is experimental: its results carry experimental=true. "
            "[allowed-write] [Duration: fast (~1-2 s per Proxmark probed).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "model": {
                    "type": "string",
                    "enum": ["pm3", "pm5"],
                    "description": "Select the attached Proxmark by model.",
                },
                "port": {
                    "type": "string",
                    "description": "Serial port for the PM3 device (e.g. /dev/ttyACM0). "
                    "Omit to auto-detect.",
                },
                "engagement_name": {
                    "type": "string",
                    "description": "Target device or engagement name used for the folder",
                },
                "engagement_path": {
                    "type": "string",
                    "description": "Path to an engagement folder (from project-mcp). If provided, writes to <engagement_path>/pm3/ instead of creating a standalone engagement.",
                },
            },
            "required": ["engagement_name"],
        },
    ),
    Tool(
        name="disconnect",
        description="Disconnect a PM3 session by session ID. [allowed-write] [Duration: instant.]",
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="hw_status",
        description=(
            "Run 'hw status' and return parsed PM3 device information. "
            "[read-only] [Duration: fast (~1-2 s -- single pm3 command round-trip).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="detect_tag",
        description=(
            "Run 'auto' to detect any nearby RFID/NFC tag. "
            "Returns raw PM3 output. "
            "[read-only] [Duration: fast (~1-2 s -- single pm3 command round-trip).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="hf_info",
        description=(
            "Run 'hf search' and, if a tag is found, 'hf 14a info'. "
            "Returns combined parsed result. "
            "[read-only] [Duration: fast (~2-4 s -- two pm3 command round-trips).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="lf_info",
        description=(
            "Run 'lf search' and return parsed low-frequency tag information. "
            "[read-only] [Duration: fast (~2-5 s -- lf search samples for a short window).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="read_block",
        description=(
            "Read a single MIFARE Classic block by number. "
            "Returns hex and ASCII representations. "
            "[read-only] [Duration: fast (~1-2 s -- single block read).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
                "block_num": {
                    "type": "integer",
                    "description": "Block number to read (0-based)",
                },
                "key": {
                    "type": "string",
                    "default": "FFFFFFFFFFFF",
                    "description": "Authentication key (12 hex chars, no spaces)",
                },
                "key_type": {
                    "type": "string",
                    "default": "A",
                    "description": "Key type: A or B",
                },
            },
            "required": ["session_id", "block_num"],
        },
    ),
    Tool(
        name="dump_tag",
        description=(
            "Dump a tag to the engagement artifacts directory. "
            "Supports MIFARE Classic 1K/4K and MIFARE Ultralight. "
            "[read-only] [Duration: slow (~30-60 s for MIFARE Classic 1K/4K -- "
            "reads all sectors sequentially). Background-dispatch recommended.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
                "tag_type": {
                    "type": "string",
                    "enum": ["mf1k", "mf4k", "mfu"],
                    "description": "Tag type: mf1k (MIFARE Classic 1K), "
                    "mf4k (MIFARE Classic 4K), mfu (MIFARE Ultralight)",
                },
                "key_file": {
                    "type": "string",
                    "description": "Path to a key dictionary file for MIFARE Classic dumps",
                },
            },
            "required": ["session_id", "tag_type"],
        },
    ),
    Tool(
        name="autopwn",
        description=(
            "Run 'hf mf autopwn' to automatically recover all MIFARE Classic keys. "
            "Chains dictionary, darkside, nested, and hardnested attacks as needed; the "
            "dictionary stage uses the client's hardcoded keys plus the configured MIFARE "
            "dictionary (if any). Returns recovered keys and dump path. "
            "[read-only] [Duration: very-slow (timeout 10 min plus ~0.25 s per configured "
            "dictionary key, ~20 min with the stock 2.5k-key file; a timeout returns the "
            "keys found so far with partial=true). Background-dispatch required.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
                "use_dictionary": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include the configured MIFARE dictionary in the dictionary "
                    "stage. False: built-in keys only, then straight to darkside, nested, "
                    "hardnested or static nested. Use False on weak-PRNG cards.",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="darkside",
        description=(
            "Run 'hf mf darkside' to recover a MIFARE Classic key using the "
            "darkside attack. Only works on cards with a weak PRNG. "
            "[read-only] [Duration: slow (~30-120 s -- PRNG-dependent). "
            "Background-dispatch recommended.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="nested",
        description=(
            "Run 'hf mf nested' to recover unknown MIFARE Classic keys using a "
            "known key. Requires a working key for at least one sector. "
            "[read-only] [Duration: slow (~30-120 s per sector depending on nonce "
            "collection). Background-dispatch recommended.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
                "known_key": {
                    "type": "string",
                    "description": "Known authentication key (12 hex chars, no spaces)",
                },
                "known_key_type": {
                    "type": "string",
                    "default": "A",
                    "description": "Key type for the known key: A or B",
                },
                "target_sector": {
                    "type": "integer",
                    "description": "Sector number to attack",
                },
                "target_key_type": {
                    "type": "string",
                    "default": "A",
                    "description": "Key type to recover on the target sector: A or B",
                },
            },
            "required": ["session_id", "known_key", "target_sector"],
        },
    ),
    Tool(
        name="hardnested",
        description=(
            "Run 'hf mf hardnested' to recover unknown MIFARE Classic keys using a "
            "known key. Works on cards with a hard PRNG where nested fails. "
            "[read-only] [Duration: very-slow (5-30+ min -- hard PRNG nonce collection "
            "is CPU-intensive). Background-dispatch required.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
                "known_key": {
                    "type": "string",
                    "description": "Known authentication key (12 hex chars, no spaces)",
                },
                "known_key_type": {
                    "type": "string",
                    "default": "A",
                    "description": "Key type for the known key: A or B",
                },
                "target_sector": {
                    "type": "integer",
                    "description": "Sector number to attack",
                },
                "target_key_type": {
                    "type": "string",
                    "default": "A",
                    "description": "Key type to recover on the target sector: A or B",
                },
            },
            "required": ["session_id", "known_key", "target_sector"],
        },
    ),
    Tool(
        name="chk_keys",
        description=(
            "Run 'hf mf chk' to test the client's default keys, the configured MIFARE "
            "dictionary (if any) and key_list against all sectors. "
            "Returns which keys authenticate to which sectors. "
            "[read-only] [Duration: slow (~10-15 s with use_dictionary=false; with a "
            "configured dictionary up to ~0.2 s per key when nothing matches, e.g. ~8 min "
            "for the stock 2.5k-key file). Background-dispatch recommended.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
                "key_list": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Additional keys to test (12 hex chars each), on top "
                    "of the client's hardcoded keys and, with use_dictionary, the configured "
                    "MIFARE dictionary.",
                },
                "use_dictionary": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include the configured MIFARE dictionary. False: built-in "
                    "keys and key_list only (~10-15 s worst case), for quick triage",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="desfire_info",
        description=(
            "Run 'hf mfdes info' on a DESFire tag. Returns UID, version, "
            "storage, applications, auth methods, signature verification. "
            "[read-only] [Duration: fast (~2-5 s -- info command plus signature check).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="desfire_apps",
        description=(
            "Enumerate DESFire applications without authentication. "
            "Returns AIDs, descriptions, and auth requirements per app. "
            "[read-only] [Duration: fast (~2-5 s -- AID enumeration over NFC).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="desfire_files",
        description=(
            "List files in a DESFire application (typically requires auth). "
            "An auth-required error is itself a finding: properly secured. "
            "[read-only] [Duration: fast (~2-5 s -- file listing over NFC).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Session ID returned by connect",
                },
                "aid": {
                    "type": "string",
                    "description": "Application ID (hex, e.g. 000357)",
                },
            },
            "required": ["session_id", "aid"],
        },
    ),
    Tool(
        name="iclass_info",
        description=(
            "Get iCLASS / PicoPass tag information (CSN, card type). "
            "[read-only] [Duration: fast (~1-2 s -- single pm3 command round-trip).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Session ID returned by connect"},
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="iclass_rdbl",
        description=(
            "Read an iCLASS / PicoPass block. Blocks 0-4 are usually readable without a key. "
            "[read-only] [Duration: fast (~1-2 s -- single block read).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Session ID returned by connect"},
                "block_num": {"type": "integer", "description": "Block number to read"},
                "key": {"type": "string", "description": "8-byte hex key (omit for unauthenticated read)"},
                "credit": {"type": "boolean", "default": False, "description": "Use credit key instead of debit key"},
            },
            "required": ["session_id", "block_num"],
        },
    ),
    Tool(
        name="iso15693_info",
        description=(
            "Get ISO 15693 tag information (UID, type, manufacturer). "
            "[read-only] [Duration: fast (~1-2 s -- single pm3 command round-trip).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Session ID returned by connect"},
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="iso15693_rdbl",
        description=(
            "Read an ISO 15693 block. "
            "[read-only] [Duration: fast (~1-2 s -- single block read).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Session ID returned by connect"},
                "block_num": {"type": "integer", "description": "Block number to read"},
            },
            "required": ["session_id", "block_num"],
        },
    ),
    Tool(
        name="iclass_dump",
        description=(
            "Dump iCLASS / PicoPass tag memory to file. "
            "[read-only] [Duration: slow (~15-60 s -- reads all blocks). "
            "Background-dispatch recommended.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Session ID returned by connect"},
                "key": {"type": "string", "description": "8-byte debit key hex (omit for unauthenticated)"},
                "credit_key": {"type": "string", "description": "8-byte credit key hex"},
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="iso15693_dump",
        description=(
            "Dump ISO 15693 tag memory to file. "
            "[read-only] [Duration: slow (~15-60 s -- reads all blocks). "
            "Background-dispatch recommended.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Session ID returned by connect"},
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="iclass_chk",
        description=(
            "Check iCLASS keys from the stock dictionary, or the configured iCLASS "
            "dictionary instead when one is set (elite checks use the stock elite "
            "dictionary, or the configured iclass_elite one). "
            "[read-only] [Duration: slow (~20-90 s -- tests each dictionary key). "
            "Background-dispatch recommended.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Session ID returned by connect"},
                "credit": {"type": "boolean", "default": False, "description": "Check as credit key"},
                "elite": {"type": "boolean", "default": False, "description": "Apply elite key diversification"},
                "use_dictionary": {
                    "type": "boolean",
                    "default": True,
                    "description": "Use the configured iclass / iclass_elite dictionary. "
                    "False: the client's stock dictionary",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="iclass_loclass",
        description=(
            "Recover iCLASS key via loclass attack. Requires a trace file "
            "from 'hf iclass sim -t 2'. "
            "[read-only] [Duration: slow (~30-120 s -- LOCLASS offline recovery). "
            "Background-dispatch recommended.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Session ID returned by connect"},
                "trace_file": {"type": "string", "description": "Path to NR/MAC trace file (omit for default)"},
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="mf_wrbl",
        description=(
            "Write a MIFARE Classic block. DESTRUCTIVE: overwrites tag data permanently. "
            "[approval-write] [Duration: fast (~1-2 s -- single block write).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "block_num": {"type": "integer", "description": "Block number to write"},
                "key": {"type": "string", "description": "Authentication key (12 hex chars)"},
                "key_type": {"type": "string", "default": "A", "description": "Key type: A or B"},
                "data": {"type": "string", "description": "Data to write (32 hex chars = 16 bytes)"},
                "_confirmed": {"type": "boolean", "default": False, "description": "Set true to confirm execution"},
            },
            "required": ["session_id", "block_num", "key", "data"],
        },
        annotations={"destructiveHint": True, "readOnlyHint": False},
    ),
    Tool(
        name="mf_restore",
        description=(
            "Restore a full dump to a MIFARE Classic tag. DESTRUCTIVE: overwrites entire tag. "
            "[approval-write] [Duration: slow (~30-60 s -- writes all sectors). "
            "Background-dispatch recommended.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "dump_file": {"type": "string", "description": "Path to .bin dump file"},
                "key_file": {"type": "string", "description": "Path to key file (optional)"},
                "tag_size": {"type": "string", "default": "1k", "description": "Tag size: 1k or 4k"},
                "_confirmed": {"type": "boolean", "default": False, "description": "Set true to confirm execution"},
            },
            "required": ["session_id", "dump_file"],
        },
        annotations={"destructiveHint": True, "readOnlyHint": False},
    ),
    Tool(
        name="iclass_wrbl",
        description=(
            "Write an iCLASS block. DESTRUCTIVE: overwrites tag data permanently. "
            "[approval-write] [Duration: fast (~1-2 s -- single block write).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "block_num": {"type": "integer", "description": "Block number to write"},
                "key": {"type": "string", "description": "8-byte hex key"},
                "data": {"type": "string", "description": "Data to write (16 hex chars = 8 bytes)"},
                "credit": {"type": "boolean", "default": False, "description": "Use credit key"},
                "_confirmed": {"type": "boolean", "default": False, "description": "Set true to confirm execution"},
            },
            "required": ["session_id", "block_num", "key", "data"],
        },
        annotations={"destructiveHint": True, "readOnlyHint": False},
    ),
    Tool(
        name="iso15693_wrbl",
        description=(
            "Write an ISO 15693 block. DESTRUCTIVE: overwrites tag data permanently. "
            "[approval-write] [Duration: fast (~1-2 s -- single block write).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "block_num": {"type": "integer", "description": "Block number to write"},
                "data": {"type": "string", "description": "Data to write (8 hex chars = 4 bytes)"},
                "_confirmed": {"type": "boolean", "default": False, "description": "Set true to confirm execution"},
            },
            "required": ["session_id", "block_num", "data"],
        },
        annotations={"destructiveHint": True, "readOnlyHint": False},
    ),
    Tool(
        name="sniff_start",
        description=(
            "Start sniffing reader-tag communication. BLOCKS until user presses the PM3 button. "
            "Position the PM3 between reader and tag before calling. "
            "[allowed-write] [Duration: instant (returns immediately after starting sniffer). "
            "Lifecycle: persistent -- sniffer runs until user presses PM3 button. "
            "Call sniff_stop to retrieve trace data.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Session ID returned by connect"},
                "protocol": {
                    "type": "string",
                    "enum": ["14a", "iclass", "15693"],
                    "description": "Protocol to sniff: 14a (MIFARE), iclass, or 15693",
                },
            },
            "required": ["session_id", "protocol"],
        },
    ),
    Tool(
        name="sniff_stop",
        description=(
            "Retrieve and decode sniffed trace data. Call after sniff_start completes "
            "(user pressed PM3 button). Saves trace file and returns decoded exchanges. "
            "[allowed-write] [Duration: fast (~2-5 s -- trace decode and file save).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Session ID returned by connect"},
                "protocol": {
                    "type": "string",
                    "enum": ["14a", "iclass", "15693"],
                    "description": "Protocol that was sniffed (must match sniff_start)",
                },
            },
            "required": ["session_id", "protocol"],
        },
    ),
]


@app.list_tools()
async def list_tools():
    return TOOL_DEFINITIONS


@app.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name == "connect" and "project_path" in arguments:
        return [TextContent(type="text", text=json.dumps(
            {"error": "project_path was renamed to engagement_path in v0.3; "
                      "pass engagement_path instead.", "tool": name}, indent=2))]
    tier = classify_tool(name)
    logger.info("tool=%s tier=%s args=%s", name, tier.value, arguments)

    if tier == SafetyTier.APPROVAL_WRITE:
        # Strict: _confirmed must be literal boolean True. Reject truthy
        # values like 1, "true", "yes" to avoid accidental write confirmation.
        if arguments.get("_confirmed") is not True:
            desc = f"{name}({', '.join(f'{k}={v}' for k, v in arguments.items())})"
            return [TextContent(
                type="text",
                text=json.dumps({
                    "confirmation_required": True,
                    "tool": name,
                    "arguments": arguments,
                    "message": f"APPROVAL REQUIRED: {desc}. "
                    f"Re-call with _confirmed=true (boolean) to execute.",
                }),
            )]
        arguments = {k: v for k, v in arguments.items() if k != "_confirmed"}

    try:
        if name == "list_devices":
            result = await tools.tool_list_devices(manager=connection_manager)

        elif name == "connect":
            result = await tools.tool_connect(
                manager=connection_manager,
                port=arguments.get("port"),
                engagement_name=arguments["engagement_name"],
                engagement_path=arguments.get("engagement_path"),
                model=arguments.get("model"),
            )

        elif name == "disconnect":
            result = await tools.tool_disconnect(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "hw_status":
            result = await tools.tool_hw_status(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "detect_tag":
            result = await tools.tool_detect_tag(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "hf_info":
            result = await tools.tool_hf_info(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "lf_info":
            result = await tools.tool_lf_info(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "read_block":
            result = await tools.tool_read_block(
                manager=connection_manager,
                session_id=arguments["session_id"],
                block_num=arguments["block_num"],
                key=arguments.get("key", "FFFFFFFFFFFF"),
                key_type=arguments.get("key_type", "A"),
            )

        elif name == "dump_tag":
            result = await tools.tool_dump_tag(
                manager=connection_manager,
                session_id=arguments["session_id"],
                tag_type=arguments["tag_type"],
                key_file=arguments.get("key_file"),
            )

        elif name == "autopwn":
            result = await tools.tool_autopwn(
                manager=connection_manager,
                session_id=arguments["session_id"],
                use_dictionary=arguments.get("use_dictionary", True),
            )

        elif name == "darkside":
            result = await tools.tool_darkside(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "nested":
            result = await tools.tool_nested(
                manager=connection_manager,
                session_id=arguments["session_id"],
                known_key=arguments["known_key"],
                known_key_type=arguments.get("known_key_type", "A"),
                target_sector=arguments["target_sector"],
                target_key_type=arguments.get("target_key_type", "A"),
            )

        elif name == "hardnested":
            result = await tools.tool_hardnested(
                manager=connection_manager,
                session_id=arguments["session_id"],
                known_key=arguments["known_key"],
                known_key_type=arguments.get("known_key_type", "A"),
                target_sector=arguments["target_sector"],
                target_key_type=arguments.get("target_key_type", "A"),
            )

        elif name == "chk_keys":
            result = await tools.tool_chk_keys(
                manager=connection_manager,
                session_id=arguments["session_id"],
                key_list=arguments.get("key_list"),
                use_dictionary=arguments.get("use_dictionary", True),
            )

        elif name == "desfire_info":
            result = await tools.tool_desfire_info(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "desfire_apps":
            result = await tools.tool_desfire_apps(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "desfire_files":
            result = await tools.tool_desfire_files(
                manager=connection_manager,
                session_id=arguments["session_id"],
                aid=arguments["aid"],
            )

        elif name == "iclass_info":
            result = await tools.tool_iclass_info(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "iclass_rdbl":
            result = await tools.tool_iclass_rdbl(
                manager=connection_manager,
                session_id=arguments["session_id"],
                block_num=arguments["block_num"],
                key=arguments.get("key"),
                credit=arguments.get("credit", False),
            )

        elif name == "iso15693_info":
            result = await tools.tool_iso15693_info(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "iso15693_rdbl":
            result = await tools.tool_iso15693_rdbl(
                manager=connection_manager,
                session_id=arguments["session_id"],
                block_num=arguments["block_num"],
            )

        elif name == "iclass_dump":
            result = await tools.tool_iclass_dump(
                manager=connection_manager,
                session_id=arguments["session_id"],
                key=arguments.get("key"),
                credit_key=arguments.get("credit_key"),
            )

        elif name == "iso15693_dump":
            result = await tools.tool_iso15693_dump(
                manager=connection_manager,
                session_id=arguments["session_id"],
            )

        elif name == "iclass_chk":
            result = await tools.tool_iclass_chk(
                manager=connection_manager,
                session_id=arguments["session_id"],
                credit=arguments.get("credit", False),
                elite=arguments.get("elite", False),
                use_dictionary=arguments.get("use_dictionary", True),
            )

        elif name == "iclass_loclass":
            result = await tools.tool_iclass_loclass(
                manager=connection_manager,
                session_id=arguments["session_id"],
                trace_file=arguments.get("trace_file"),
            )

        elif name == "mf_wrbl":
            result = await tools.tool_mf_wrbl(
                manager=connection_manager,
                session_id=arguments["session_id"],
                block_num=arguments["block_num"],
                key=arguments["key"],
                key_type=arguments.get("key_type", "A"),
                data=arguments["data"],
            )

        elif name == "mf_restore":
            result = await tools.tool_mf_restore(
                manager=connection_manager,
                session_id=arguments["session_id"],
                dump_file=arguments["dump_file"],
                key_file=arguments.get("key_file"),
                tag_size=arguments.get("tag_size", "1k"),
            )

        elif name == "iclass_wrbl":
            result = await tools.tool_iclass_wrbl(
                manager=connection_manager,
                session_id=arguments["session_id"],
                block_num=arguments["block_num"],
                key=arguments["key"],
                data=arguments["data"],
                credit=arguments.get("credit", False),
            )

        elif name == "iso15693_wrbl":
            result = await tools.tool_iso15693_wrbl(
                manager=connection_manager,
                session_id=arguments["session_id"],
                block_num=arguments["block_num"],
                data=arguments["data"],
            )

        elif name == "sniff_start":
            result = await tools.tool_sniff_start(
                manager=connection_manager,
                session_id=arguments["session_id"],
                protocol=arguments["protocol"],
            )

        elif name == "sniff_stop":
            result = await tools.tool_sniff_stop(
                manager=connection_manager,
                session_id=arguments["session_id"],
                protocol=arguments["protocol"],
            )

        else:
            result = {"error": f"Unknown tool: {name}"}

    except Exception as exc:
        logger.error("tool=%s error=%s", name, exc)
        result = {"error": str(exc), "tool": name}

    result = _annotate_pm5(name, arguments, result)
    return [TextContent(type="text", text=json.dumps(result, indent=2))]


def _annotate_pm5(name: str, arguments: dict, result: dict) -> dict:
    """Mark results from PM5 sessions experimental, adding a note where known fixes are pending."""
    session_id = arguments.get("session_id")
    session = connection_manager.get(session_id) if session_id else None
    if not isinstance(result, dict) or not session or session.get("model") != "pm5":
        return result
    annotated = {**result, "experimental": True}
    if name in PM5_NOTES:
        annotated["pm5_note"] = PM5_NOTES[name]
    return annotated


async def main():
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
