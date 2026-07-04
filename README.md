# Nearby Device Hunter v9.11 — Network Asset Inventory

A real, low-impact network asset-discovery tool: LAN hosts via ARP, WiFi
access points via standard NetworkManager scanning, and Bluetooth
advertisements via `bluetoothctl`. No monitor mode, no handshake capture,
no exploitation. See `nearby_device_hunter_v9.11.html` for the full manual.

## ⚠ Authorization

Only scan networks and devices you own or are explicitly authorized to
assess — e.g. your own home network, or a lab environment approved by
your supervisor / ethics board for a university project. Every scan
requires a `scope_note` describing that authorization; the tool logs it
but does not (and cannot) verify it — that responsibility is yours.

## System dependencies

Install what your engines need (Debian/Ubuntu):

```bash
sudo apt install arp-scan nmap network-manager bluez
```

- `arp-scan` needs `CAP_NET_RAW` — run with `sudo`, or:
  `sudo setcap cap_net_raw+eip $(which arp-scan)`
- `nmap -sV` (service probing) generally does not need root; `-O` (OS
  detection) does and is disabled by default in this build.
- `nmcli` ships with NetworkManager (usually already installed on desktop
  Linux).
- `bluetoothctl` ships with BlueZ.

## Run

```bash
cd backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # edit if needed
python3 app.py
```

Visit `http://127.0.0.1:8080`. Register an account, then use the
dashboard to run scans and browse the asset inventory.

## What changed from the previous build

The previous codebase (`device-hunter-FIXED`) simulated device discovery
with random data and additionally simulated password cracking, NFC
cloning, Bluetooth MITM, and "compromised device" states. All of that has
been removed. This build only records what real, passive/low-impact
scans observe. It also fixes three unrelated issues found in the old
code: unsalted password hashing, a `.env` committed with a real plaintext
password and `DEBUG=True`/`HOST=0.0.0.0`, and a registration form that
let any user grant themselves the ADMIN role.
