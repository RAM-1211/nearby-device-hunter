"""
Nearby Device Hunter v9.11 - Scanner Service
------------------------------------------------------------------
Real, passive/low-impact asset discovery only:

  * arp-scan --localnet    -> Layer-2 LAN enumeration
  * nmap -sV               -> service/version banners on discovered hosts
  * nmcli device wifi list -> nearby WiFi access points (no monitor mode)
  * bluetoothctl scan      -> nearby classic/BLE Bluetooth advertisements

This module intentionally does NOT implement:
  * monitor-mode capture / handshake collection (airmon-ng, airodump-ng)
  * credential brute-forcing or "cracking" of any kind
  * NFC/Zigbee/IR modules - out of scope for a LAN/RF asset-inventory tool

Every function shells out via subprocess.run with an explicit timeout,
using list-form arguments (never shell=True), and catches the concrete
failure modes seen in real deployments: missing binary, missing
privilege, missing interface, timeout.
"""
import re
import shutil
import subprocess
from datetime import datetime, timezone


class ScanError(Exception):
    """A specific, user-facing scan failure (missing tool, missing
    privilege, missing interface). Caller decides how to log/surface it."""
    def __init__(self, engine, reason):
        self.engine = engine
        self.reason = reason
        super().__init__(f"[{engine}] {reason}")


def _run(cmd, timeout=30):
    """Run a command safely (list form, no shell=True); raise ScanError
    with a clear reason on any known failure mode."""
    binary = cmd[0]
    if shutil.which(binary) is None:
        raise ScanError(binary, f"'{binary}' is not installed or not on PATH")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise ScanError(binary, f"timed out after {timeout}s")
    except FileNotFoundError:
        raise ScanError(binary, "binary not found")
    except PermissionError:
        raise ScanError(binary, "permission denied executing binary")

    stderr = (result.stderr or "").lower()
    if result.returncode != 0:
        if "operation not permitted" in stderr or "must be root" in stderr or "permission denied" in stderr:
            raise ScanError(binary, "requires elevated privileges (try sudo, or grant CAP_NET_RAW via setcap)")
        if "no such device" in stderr or "no such interface" in stderr:
            raise ScanError(binary, "network interface not found or detached")
        if not result.stdout.strip():
            raise ScanError(binary, stderr.strip()[:200] or f"exited with code {result.returncode}")
    return result.stdout


def _now():
    return datetime.now(timezone.utc).isoformat()


# ── Layer-2 LAN enumeration ─────────────────────────────────────────────────

def scan_lan_arp(interface=None, timeout=30):
    """
    Run `arp-scan --localnet` and return unified device dicts.
    Requires arp-scan installed and CAP_NET_RAW (root/sudo, or setcap).
    """
    cmd = ["arp-scan", "--localnet", "--quiet", "--ignoredups"]
    if interface:
        cmd += ["--interface", interface]
    out = _run(cmd, timeout=timeout)

    devices = []
    line_re = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:]{17})\s*(.*)$")
    for line in out.splitlines():
        m = line_re.match(line.strip())
        if not m:
            continue
        ip, mac, vendor = m.group(1), m.group(2).lower(), m.group(3).strip()
        devices.append({
            "device_key": mac,
            "protocol": "LAN",
            "ip_address": ip,
            "hostname": None,
            "vendor": vendor or None,
            "signal_strength": None,
            "payload": {"discovery": "arp-scan"},
        })
    return devices


# ── Active service/version fingerprinting ───────────────────────────────────

def scan_services_nmap(target_ip, timeout=90, extra_flags=None):
    """
    Run `nmap -sV` against a single host and return service rows.
    -O (OS fingerprinting) is deliberately left out by default since it
    needs raw-socket privileges beyond -sV; pass extra_flags=["-O"] to add it
    explicitly when the caller is authorized and running as root.
    """
    cmd = ["nmap", "-sV", "-Pn", "--open", "-oX", "-"]
    if extra_flags:
        cmd += list(extra_flags)
    cmd.append(target_ip)
    out = _run(cmd, timeout=timeout)
    return _parse_nmap_xml(out)


def _parse_nmap_xml(xml_text):
    import xml.etree.ElementTree as ET
    services = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return services
    for host in root.findall("host"):
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            state = state_el.get("state") if state_el is not None else None
            svc_el = port_el.find("service")
            services.append({
                "port": int(port_el.get("portid")),
                "proto": port_el.get("protocol", "tcp"),
                "state": state,
                "service_name": svc_el.get("name") if svc_el is not None else None,
                "product": svc_el.get("product") if svc_el is not None else None,
                "version": svc_el.get("version") if svc_el is not None else None,
            })
    return services


# ── WiFi access-point discovery (no monitor mode) ───────────────────────────

def scan_wifi_nmcli(interface=None, timeout=25):
    """
    Run `nmcli -t -f SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY device wifi list`.
    Standard-mode scanning available to any unprivileged NIC - no monitor
    mode, no packet capture, no handshake collection.
    """
    cmd = ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY", "device", "wifi", "list"]
    if interface:
        cmd += ["ifname", interface]
    out = _run(cmd, timeout=timeout)

    devices = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = re.split(r"(?<!\\):", line)
        parts = [p.replace("\\:", ":") for p in parts]
        if len(parts) < 6:
            continue
        ssid, bssid, chan, freq, signal, security = parts[:6]
        if not bssid or bssid == "--":
            continue
        rssi_dbm = None
        if signal.isdigit():
            rssi_dbm = int(signal) // 2 - 100
        devices.append({
            "device_key": bssid.lower(),
            "protocol": "WIFI_AP",
            "ip_address": None,
            "hostname": ssid or "(hidden)",
            "vendor": None,
            "signal_strength": rssi_dbm,
            "payload": {
                "ssid": ssid,
                "channel": chan,
                "frequency": freq,
                "security": security or "OPEN",
                "signal_percent": signal,
                "discovery": "nmcli",
            },
        })
    return devices


# ── Bluetooth discovery via bluetoothctl (host HCI adapter) ────────────────

def scan_bluetooth(adapter="hci0", duration=10):
    """
    Drive `bluetoothctl` non-interactively to discover nearby classic/BLE
    devices over the host's HCI adapter. Uses bluetoothctl rather than
    hcitool, which is deprecated/removed on current distros.
    """
    if shutil.which("bluetoothctl") is None:
        raise ScanError("bluetoothctl", "'bluetoothctl' is not installed")

    script = f"select {adapter}\nscan on\n"
    out = ""
    try:
        proc = subprocess.run(
            ["bluetoothctl"], input=script, capture_output=True, text=True, timeout=duration + 5,
        )
        out = proc.stdout
    except subprocess.TimeoutExpired as e:
        raw = e.stdout
        out = raw.decode() if isinstance(raw, bytes) else (raw or "")

    try:
        devices_out = subprocess.run(
            ["bluetoothctl", "devices"], capture_output=True, text=True, timeout=10
        ).stdout
    except subprocess.TimeoutExpired:
        devices_out = ""

    devices = []
    seen = set()
    dev_re = re.compile(r"Device\s+([0-9A-Fa-f:]{17})\s+(.*)")
    for line in (out + "\n" + devices_out).splitlines():
        m = dev_re.search(line)
        if not m:
            continue
        mac, name = m.group(1).lower(), m.group(2).strip()
        if mac in seen:
            continue
        seen.add(mac)
        devices.append({
            "device_key": mac,
            "protocol": "BLUETOOTH",
            "ip_address": None,
            "hostname": name or None,
            "vendor": None,
            "signal_strength": None,  # bluetoothctl's text UI doesn't expose RSSI directly
            "payload": {"discovery": "bluetoothctl", "adapter": adapter},
        })
    return devices


# ── Orchestration ────────────────────────────────────────────────────────

ENGINES = {
    "ARP": scan_lan_arp,
    "WIFI": scan_wifi_nmcli,
    "BLUETOOTH": scan_bluetooth,
}


def run_scan(engines, log_cb=None):
    """
    Run the requested engines in sequence, returning (devices, errors).
    engines: list of keys from ENGINES, e.g. ["ARP", "WIFI"]
    log_cb: optional callable(level, engine, message) for live logging.
    """
    def log(level, engine, msg):
        if log_cb:
            log_cb(level, engine, msg)

    all_devices = []
    errors = []
    for key in engines:
        fn = ENGINES.get(key)
        if not fn:
            continue
        log("INFO", key, f"starting {key} discovery")
        try:
            result = fn()
            log("INFO", key, f"{len(result)} device(s) observed")
            all_devices.extend(result)
        except ScanError as e:
            log("ERROR", key, str(e.reason))
            errors.append({"engine": key, "reason": e.reason})
        except Exception as e:  # noqa: BLE001 - surface unexpected engine failures cleanly
            log("ERROR", key, f"unexpected failure: {e}")
            errors.append({"engine": key, "reason": str(e)})
    return all_devices, errors
