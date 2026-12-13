# CLAUDE.md

This file provides guidance to Claude Code when working with code in this repository.

## Project

pm3-mcp is an MCP server that wraps the Proxmark3 iceman client for RFID/NFC
tag identification and reading, exposing operations as MCP tools over stdio
transport.

## Architecture

    MCP client (Claude Code, etc.)
      |
      stdio transport
      |
    pm3-mcp (server.py)
      |
      tools.py -> connection.py -> subprocess.run("pm3 -p PORT -c CMD")
      |
    Proxmark3 (iceman fw) via USB serial

connection.py is the ONLY module that calls subprocess. Everything else talks
to connection.py. Each tool call runs a single pm3 command (no persistent
process). Each session carries its own pm3 client binary, selected by probing
with `hw version`; the client must match the device firmware.

devices.py holds pure helpers: config (~/.config/pm3-mcp/config.json, sections
"clients" model -> client path and "dictionaries" tag family -> .dic file),
/dev/serial/by-id Proxmark discovery, DeviceInfo. No subprocess calls.

Proxmark5 support is experimental. server.py `_annotate_pm5` adds
`experimental: true` (and a `pm5_note` for sniff/nested/autopwn) to every PM5
session result in one place.

parsers.py contains output parsing logic, separated from tool logic. Each PM3
command has its own parser function.

## Safety Model

Three tiers enforced at the MCP server boundary:

- **read-only**: full autonomy (list_devices, hw_status, detect_tag, hf_info, lf_info, read_block, dump_tag, autopwn, darkside, nested, hardnested, chk_keys, desfire_info, desfire_apps, desfire_files, iclass_info, iclass_rdbl, iclass_dump, iclass_chk, iclass_loclass, iso15693_info, iso15693_rdbl, iso15693_dump)
- **allowed-write**: autonomous but logged (connect, disconnect, sniff_start, sniff_stop)
- **approval-write**: blocks until human confirms (mf_wrbl, mf_restore, iclass_wrbl, iso15693_wrbl). Writing overwrites tag data irreversibly.

## Build and Run

    # Install (use project venv)
    pip install -e ".[dev]"

    # Tests (no PM3 hardware needed)
    pytest

    # Integration tests (PM3 required)
    pytest tests/ -m proxmark3

## Prerequisites

- Proxmark3 or Proxmark5 with iceman firmware, and a pm3 client built from matching source (on PATH, or per model in the config file)
- User in dialout group for serial access

## Style

- Python 3.11+
- No emojis, no em-dashes in code, comments, commits, or docs
- Commit messages: short, to the point
