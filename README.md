# pm3-mcp

MCP server for Proxmark3 RFID/NFC tag identification and reading. Wraps the [iceman firmware](https://github.com/RfidResearchGroup/proxmark3) client to detect, identify, and dump tag contents via single subprocess calls. Exposes operations as [Model Context Protocol](https://modelcontextprotocol.io/) tools over stdio transport.

Built for use with Claude Code on a Raspberry Pi 5, but works with any MCP client on any system with a Proxmark3. Proxmark5 support is experimental (see below).

## What it does

- **Tag detection:** auto-detect LF and HF tags (MIFARE, EM410x, HID, iClass, DESFire, etc.)
- **HF identification:** UID, ATQA, SAK, protocol details, PRNG weakness detection, magic tag identification
- **LF identification:** tag type, ID, modulation
- **Block reading:** read individual MIFARE Classic blocks with key authentication
- **Memory dumping:** full tag dumps (MIFARE Classic 1K/4K, Ultralight) saved as artifacts
- **Engagement logging:** timestamped command log (JSONL), per-engagement folders
- **Multiple Proxmarks:** PM3 and PM5 attached at once, each driven by the client matching its firmware

## Requirements

- Python 3.11+
- Proxmark3 with iceman firmware (`pm3` client on PATH)
- User in `dialout` group for serial access (`sudo usermod -aG dialout $USER`)
- Build iceman from source: https://github.com/RfidResearchGroup/proxmark3

## Install

```bash
git clone https://github.com/mplogas/pm3-mcp.git
cd pm3-mcp
pip install -e ".[dev]"
```

## MCP Client Configuration

Add to your `.mcp.json`:

```json
{
  "mcpServers": {
    "pm3": {
      "command": "/path/to/.venv/bin/python",
      "args": ["-m", "pm3_mcp"],
      "env": {
        "PIDEV_ENGAGEMENTS_DIR": "/path/to/engagements"
      }
    }
  }
}
```

Set `PIDEV_ENGAGEMENTS_DIR` to control where engagement logs are written. Defaults to `./engagements/` relative to the package root.

### Config file (optional)

`~/.config/pm3-mcp/config.json` (override the path with `PM3_MCP_CONFIG`). Both sections are optional:

```json
{
  "clients": {
    "pm3": "/usr/local/bin/pm3",
    "pm5": "/home/user/proxmark/proxmark3-pm5fw/client/proxmark3"
  },
  "dictionaries": {
    "mifare": "/usr/local/share/proxmark3/dictionaries/mfc_default_keys.dic",
    "iclass": "/home/user/keys/iclass_keys.dic"
  }
}
```

**clients:** the pm3 client must be built from the same source as the device firmware; a mismatch fails with `Capabilities structure version ... (v7 != v13)`. When several Proxmarks run different firmware, map each model to its client.

Without `clients`, the `pm3` found on PATH is used for every device. Each attached Proxmark is probed with `hw version` through every configured client; the first that talks wins and is cached per USB serial for the process lifetime. The config is re-read on each probe; an invalid file makes `list_devices` and `connect` return an error.

**dictionaries:** one `.dic` key file per tag family, passed to the client as `-f`.

- `mifare`: used by `chk_keys` and `autopwn`, added to the client's hardcoded default keys (61 in the March 2026 Iceman build, 64 in later builds such as the PM5 client). Without it, those tools try only the hardcoded keys, not the stock `mfc_default_keys.dic`.
- `iclass`: used by `iclass_chk`, replaces the stock `iclass_default_keys.dic`. Include the stock keys in it if you still want them.
- `iclass_elite`: used by `iclass_chk` with `elite`, replaces the stock `iclass_elite_keys.dic`. Without it, elite checks keep the stock elite dictionary.

Paths must be absolute, end in `.dic` (the client appends `.dic` to anything else), stay under 1000 bytes, and contain no whitespace, quotes or `;` (the path is spliced into the client command). Unknown config sections, unknown families, and unreadable files are errors. Results report the `dictionary` used, and a run where the client loaded zero keys from it, or timed out, returns an error instead of "no keys found".

Large dictionaries are slow on the Proxmark itself: with no matching key, a PM3 needed about 0.19 s per key on a 1K card (2506 keys: 479 s with `hf mf chk`, 453 s with `hf mf fchk`). `chk_keys`, `autopwn` and `iclass_chk` extend their timeouts by 0.25 s per dictionary key.

All three tools take `use_dictionary` (default `true`). With `false` they skip the configured file without reading the config:

- `chk_keys`: built-in keys plus `key_list` only, about 10-15 s worst case, 60 s timeout.
- `autopwn`: the dictionary stage uses built-in keys only (seconds), then darkside, nested, hardnested or static nested as usual, 600 s timeout. Use it on weak-PRNG cards, where those attacks beat thousands of dictionary attempts.
- `iclass_chk`: the client's stock `iclass_default_keys.dic` (29 keys) or, with `elite`, `iclass_elite_keys.dic` (729 keys). iCLASS has no hardcoded list, so "skip" means "stock file", not "built-in keys".

Every result of a client run from these tools carries `dictionary`: the configured file passed with `-f`, or `null` when none was passed. Errors raised before the client runs (bad config, unknown session, invalid `key_list`) do not. A timeout returns the keys found before the deadline with `"partial": true` and an `error`; the remaining sectors are unknown, not resistant.

### Proxmark5 status

PM5 support is experimental. The device is identified by the `[ Proxmark5 ]` banner in `hw version`. All tools run on it unchanged, and every result from a PM5 session carries `"experimental": true`. `sniff_*`, `nested` and `autopwn` additionally carry a `pm5_note`: upstream Iceman fixes for PM5 sniff sample handling (#3917) and weak-PRNG nested recovery (#3709) are in progress, so failures there may be firmware artifacts. PM5-specific features (Flipper link, BLE/WiFi module, power management) are not exposed. Tested against PM5 firmware `v4.21611-1911-g23ce7229a` (detect, info, key check, autopwn and dump match a PM3 byte for byte on a MIFARE Classic 1K). Sniff on PM5 is not bench-tested.

## Tools

| Tool | Safety Tier | Description |
|---|---|---|
| `list_devices` | read-only | Attached Proxmarks: port, USB serial, model, firmware, working client |
| `hw_status` | read-only | Device info, firmware, key dictionaries loaded |
| `detect_tag` | read-only | Auto-detect any LF/HF tag on the reader |
| `hf_info` | read-only | Detailed HF tag identification (ISO14443A) |
| `lf_info` | read-only | LF tag protocol identification |
| `read_block` | read-only | Read a single MIFARE Classic block |
| `dump_tag` | read-only | Full memory dump (MIFARE Classic 1K/4K, Ultralight) |
| `autopwn` | read-only | Auto-recover all MIFARE Classic keys (dictionary + darkside + nested + hardnested) |
| `darkside` | read-only | Recover one key via PRNG weakness |
| `nested` | read-only | Recover key using known key (weak PRNG) |
| `hardnested` | read-only | Recover key using known key (hard PRNG) |
| `chk_keys` | read-only | Dictionary check against all sectors |
| `desfire_info` | read-only | DESFire tag details: UID, version, storage, apps, signature |
| `desfire_apps` | read-only | Enumerate DESFire applications and their auth requirements |
| `desfire_files` | read-only | List files in a DESFire application (usually requires auth) |
| `iclass_info` | read-only | iCLASS / PicoPass tag information (CSN, card type) |
| `iclass_rdbl` | read-only | Read an iCLASS block (blocks 0-4 usually readable without key) |
| `iclass_dump` | read-only | Dump iCLASS tag memory to file |
| `iclass_chk` | read-only | Check iCLASS keys from built-in dictionary |
| `iclass_loclass` | read-only | Recover iCLASS key via loclass attack |
| `iso15693_info` | read-only | ISO 15693 tag information (UID, type, manufacturer) |
| `iso15693_rdbl` | read-only | Read an ISO 15693 block |
| `iso15693_dump` | read-only | Dump ISO 15693 tag memory to file |
| `connect` | allowed-write | Select a Proxmark (by `port` or `model`), create engagement folder |
| `disconnect` | allowed-write | Finalize command log |
| `sniff_start` | allowed-write | Start sniffing reader-tag communication (blocks until PM3 button press) |
| `sniff_stop` | allowed-write | Retrieve and decode sniffed trace data |
| `mf_wrbl` | approval-write | Write a MIFARE Classic block (requires confirmation) |
| `mf_restore` | approval-write | Restore full dump to MIFARE Classic tag (requires confirmation) |
| `iclass_wrbl` | approval-write | Write an iCLASS block (requires confirmation) |
| `iso15693_wrbl` | approval-write | Write an ISO 15693 block (requires confirmation) |

## Safety Model

Three tiers enforced at the MCP server boundary:

- **read-only:** full autonomy. Reading a tag does not alter it.
- **allowed-write:** autonomous, all calls logged. Creates engagement folders.
- **approval-write:** blocks until human confirms via `_confirmed` parameter. Writing overwrites tag data irreversibly.

## Architecture

```
pm3-mcp (server.py)
  |
  tools.py -> connection.py -> subprocess.run("pm3 -p PORT -c CMD")
  |                            parsers.py (text output -> structured dicts)
  |
Proxmark3 (iceman fw) via USB serial
```

- `connection.py` is the only module that calls subprocess. Each tool call runs one `pm3 -c` command (no persistent process).
- `parsers.py` handles the text output parsing, separated from tool logic. PM3 output format varies by command and iceman version.
- `devices.py` holds the client config and Proxmark discovery; it never calls subprocess.
- Auto-detection only probes ports whose `/dev/serial/by-id` name contains `proxmark`, so other serial devices (bus adapters, bench supplies) never receive pm3 frames. Without `/dev/serial/by-id` it falls back to every `/dev/ttyACM*`.
- With several Proxmarks attached and neither `port` nor `model` given, `connect` refuses and returns the probed device list.

## Project Integration

The `connect` tool accepts an optional `engagement_path` parameter. When provided (from project-mcp's `open_engagement`), engagement data is written to `<engagement_path>/pm3/` instead of creating a standalone folder. Omit it for standalone use.

## Known Constraints

- **~1s overhead per command:** each call connects/disconnects at USB level. Acceptable for identification workflows.
- **Output parsing fragility:** PM3 output format changes between iceman releases. Parsers may need updates on firmware upgrade.
- **Exclusive device access:** only one client can use a Proxmark at a time.
- **Client runs incognito:** every pm3 call passes `--incognito`, and every session command runs with `HOME` and cwd set to the session's `artifacts/` directory. The operator's `~/.proxmark3/preferences.json` (including its save paths), history and session logs are not used, so keys, dumps and traces always land in the engagement folder.
- **No `~/.proxmark3` lookups:** because `HOME` is redirected, files under `~/.proxmark3/` (`dictionaries/`, `resources/`, scripts) are not searched. Configure custom key files under `dictionaries` in the config file instead.
- **Client/firmware coupling:** reflashing a device while the server runs invalidates its cached client. The next command fails with a mismatch error; reconnect to re-probe.
- **Tag must be on the antenna:** RFID/NFC requires physical proximity (~5cm HF, ~10cm LF).

## Tests

```bash
pytest              # no PM3 hardware needed
pytest -m proxmark3 # integration tests, PM3 must be connected
```

## License

MIT
