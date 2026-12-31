# LanShare (轻传)

[中文](README.md) | **English**

A dependency-free local network (LAN) text and file transfer station. Run the server on one machine with **Python 3.9+**, and any other computer or phone on the same LAN can send and receive text, links, screenshots, and files directly through a web browser.

No `pip` packages, no accounts, no cloud servers, and no external CDN assets — works completely offline on a private network.

## Features

- **Zero Dependencies**: Built exclusively with the Python standard library (`http.server`, `sqlite3`, `ssl`, etc.) and a single self-contained `index.html` with inline styles, SVG icons, and scripts.
- **Text & Link Sharing**: Send up to 20,000 characters per item with `Ctrl+Enter` (`Cmd+Enter` on macOS) and one-click copy (including a clipboard fallback for plain HTTP LAN origins).
- **Clipboard Screenshot Paste**: Press `Ctrl+V` anywhere on the logged-in page to paste screenshots directly from your clipboard (supports pasting multiple images, previewing thumbnails, and removing items before sending), then press `Ctrl+Enter` to upload.
- **Inline Image Preview**: Detects PNG, JPEG, GIF, WebP, and BMP files by magic bytes (up to 20 MB for inline preview), with a full-size lightbox viewer and lossless original download.
- **Multi-File Drag & Drop**: Click or drag-and-drop multiple files (up to 100 queued files per batch) with live upload progress and mid-transfer cancellation. No file type restrictions.
- **Real-Time Sync & Search**: Auto-polling sync across connected devices, with type filters (All / Text / File), keyword search, customizable device names, and a local-device badge.
- **Local Persistence**: Stores history and files in `.lan-share-data` (SQLite database + random-ID binary files) so data survives server restarts. Records are **kept permanently by default**, with optional time-based auto-cleanup.
- **LAN Security & Optional HTTPS**:
  - Access-code authentication with per-IP rate limiting (10 failed attempts per 5 minutes)
  - `HttpOnly` + `SameSite=Strict` session cookies, CSRF tokens, and `Origin` checks
  - Strict `Host` / port validation and SHA-256 script-hash Content Security Policy (CSP)
  - Built-in TLS 1.2+ HTTPS support using your own certificate and key

## Quick Start

### Requirements

- **Python 3.9 or newer** on the host machine
- Any modern web browser on other devices

### Clone the Repository

```bash
git clone https://github.com/reesezxf/lan-share.git
cd lan-share
```

### Start the Server

**Linux / macOS / Windows CLI:**

```bash
python3 lan_share.py
# On Windows with the Python Launcher: py -3 lan_share.py
```

**Windows One-Click Launcher:**

Double-click `start.bat` and choose an access code mode when prompted:
- Press **`F`**: Use the default fixed access code (`123456`)
- Press **`R`**: Generate a random 8-digit access code for this session

You can also pass CLI arguments directly to `start.bat` (e.g., `start.bat --code MyRoom2026`) to skip the interactive prompt.

### Connect & Transfer

On startup, the terminal displays the local URL, LAN URL(s), and access code:

```text
轻传 · 局域网中转站
================================================
本机访问：http://127.0.0.1:8765
另一台电脑可尝试：http://192.168.1.23:8765
访问码模式：默认固定密码
访问码：123456
单文件上限：512 MB；总空间：2048 MB
中转记录永久保留。
```

1. Open the local URL (e.g. `http://127.0.0.1:8765`) on the host machine.
2. Open the **LAN URL** (e.g. `http://192.168.1.23:8765`) on another device on the same network — do not use `127.0.0.1` or `localhost` from another device.
3. Enter the same access code on both devices, set a device name, and start sharing.
4. Press `Ctrl+C` in the terminal to stop the server.

## CLI Options

Run `python3 lan_share.py --help` to view all available flags:

| Option | Default | Description |
| --- | --- | --- |
| `--host` | `0.0.0.0` | IPv4 bind address (`0.0.0.0` listens on all interfaces for LAN access) |
| `--port` | `8765` | Port number (`1`–`65535`) |
| `--code` | `123456` | Custom fixed access code (6–64 chars: letters, digits, `_`, `-`); mutually exclusive with `--random-code` |
| `--random-code` | Off | Generate a random 8-digit access code on startup; mutually exclusive with `--code` |
| `--data-dir` | `./.lan-share-data` | Directory for the SQLite database and uploaded files |
| `--max-file-mb` | `512` | Maximum single file size in MB |
| `--max-total-mb` | `2048` | Maximum total storage in MB (must be ≥ `--max-file-mb`) |
| `--keep-hours` | `0` | Retention duration in hours (`0`–`8760`); `0` keeps items permanently, values `> 0` keep up to the latest 100 items and prune expired entries automatically |
| `--cert` | None | Optional path to HTTPS PEM certificate (must be paired with `--key`) |
| `--key` | None | Optional path to HTTPS PEM private key (must be paired with `--cert`) |
| `--open` | Off | Automatically open the local URL in the default browser on startup |

### Examples

```bash
# Start with a random 8-digit access code and open the browser automatically
python3 lan_share.py --random-code --open

# Use a custom port and fixed access code
python3 lan_share.py --port 8766 --code MyRoom2026

# Increase size limits and enable 24-hour auto-cleanup (keeps latest 100 items)
python3 lan_share.py --max-file-mb 1024 --max-total-mb 4096 --keep-hours 24

# Store data in a custom directory
python3 lan_share.py --data-dir /path/to/lan-share-data

# Enable built-in HTTPS
python3 lan_share.py --cert server.crt --key server.key
```

## Project Structure

```text
lan-share/
├── lan_share.py       # Zero-dependency Python server (HTTP/HTTPS, auth, SQLite & file storage)
├── index.html         # Single-file web UI (must stay in the same directory as lan_share.py)
├── start.bat          # Windows launcher script
├── test_lan_share.py  # Unit tests
├── LICENSE            # MIT License
└── .lan-share-data/   # Runtime data directory (SQLite DB and uploaded files, gitignored)
```

## Running Tests

```bash
python3 -m unittest discover -v
```

## Security & Troubleshooting

- **Network Security**: Plain HTTP is used by default — the access code restricts entry but does not encrypt traffic. Use only on trusted private LANs and avoid exposing the port directly to the public internet. For encrypted transport, supply `--cert` and `--key` for HTTPS, and change the default access code or use `--random-code`.
- **Cannot Connect from Another Device**:
  1. Make sure the server terminal is still running and the host machine is not asleep.
  2. Use the LAN IP address and port shown in the startup output, not `127.0.0.1`.
  3. If the host has multiple network adapters, VPNs, or virtual interfaces, try the other LAN addresses listed at startup.
  4. Verify that your OS firewall allows incoming connections on the configured port (default `8765`) and that your Wi-Fi / corporate network does not enforce client isolation.
- **Interrupted Uploads**: Incomplete uploads are never added to history; leftover `.part` files are automatically cleaned up on the next startup.
- **Session Lifetime**: Browser sessions remain valid for 12 hours. Restarting the server requires signing in again with the access code.

## License

This project is licensed under the [MIT License](LICENSE).
