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
import socket
import subprocess
from datetime import datetime, timezone


class ScanError(Exception):
    """A specific, user-facing scan failure (missing tool, missing
    privilege, missing interface). Caller decides how to log/surface it."""
    def __init__(self, engine, reason):
        self.engine = engine
        self.reason = reason
        super().__init__(f"[{engine}] {reason}")


# Static MAC -> hostname overrides, pulled from router DHCP/WiFi client list
# Add more entries here anytime a new device's real name is confirmed
KNOWN_DEVICES = {
    "10:3f:44:84:d4:10": "Redmi9Prim",
    "2c:1b:3a:e6:26:ab": "Acer-DESKTOP-AL18NSF",
    "82:22:41:3e:27:29": "POCO-M6-Plus-5G",
}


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


# ── TTL-based OS guess (cheap, no root required) ────────────────────────────
# Common default initial TTLs. A single hop's decrement usually still lands
# closest to the nearest of these, so this is a coarse guess, not a fact.
_TTL_GUESS_TABLE = [
    (64, "Linux / Android / macOS"),
    (128, "Windows"),
    (255, "Network device (router/switch) / some BSD"),
]


def guess_os_from_ttl(ip, timeout=2):
    """
    Ping the host once and infer OS family from the IP TTL in the reply.
    This is a well-known, coarse heuristic - not a fingerprint - since
    many different OSes share default TTLs and any hop count reduces it
    further. Returns (guess_str, ttl_int) or (None, None) if unreachable.
    """
    if shutil.which("ping") is None:
        return None, None
    try:
        out = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout), ip],
            capture_output=True, text=True, timeout=timeout + 2
        ).stdout
    except Exception:
        return None, None
    m = re.search(r"ttl=(\d+)", out, re.IGNORECASE)
    if not m:
        return None, None
    ttl = int(m.group(1))
    best_guess = None
    for base_ttl, label in _TTL_GUESS_TABLE:
        if ttl <= base_ttl:
            best_guess = label
            break
    return best_guess or "Unknown", ttl


# ── nmap -O OS fingerprinting (requires root, more accurate than TTL) ──────
def scan_os_nmap(target_ip, timeout=60):
    """
    Run `nmap -O` against a single host for a more confident OS guess than
    the TTL heuristic. Requires raw-socket privileges (root/sudo). Returns
    (guess_str, accuracy_percent) or (None, None) if it can't determine one.
    """
    cmd = ["nmap", "-O", "-Pn", "--osscan-guess", "-oX", "-", target_ip]
    try:
        out = _run(cmd, timeout=timeout)
    except ScanError:
        return None, None
    try:
        import xml.etree.ElementTree as ET
        root = ET.fromstring(out)
        host = root.find("host")
        if host is None:
            return None, None
        os_el = host.find("os")
        if os_el is None:
            return None, None
        match = os_el.find("osmatch")
        if match is None:
            return None, None
        return match.get("name"), match.get("accuracy")
    except Exception:
        return None, None


# ── Rough uptime estimate from TCP timestamp option ─────────────────────────
def estimate_uptime_seconds(target_ip, port=80, timeout=5):
    """
    Ask nmap for the TCP timestamp option on an open port and estimate
    system uptime from it. Approximate only - timestamp clock rates vary
    by OS - so treat the result as order-of-magnitude, not precise.
    Returns seconds (int) or None.
    """
    cmd = ["nmap", "-Pn", "-p", str(port), "--script", "tcp-timestamps", "-oX", "-", target_ip]
    try:
        out = _run(cmd, timeout=timeout + 20)
    except ScanError:
        return None
    m = re.search(r"[Uu]ptime guess:\s*([\d.]+)\s*days", out)
    if m:
        try:
            return int(float(m.group(1)) * 86400)
        except ValueError:
            return None
    return None


# ── Device-type classification heuristic ────────────────────────────────────
_PRINTER_PORTS = {9100, 631, 515}
_ROUTER_HINT_PORTS = {80, 443, 53}


def classify_device_type(vendor=None, hostname=None, open_ports=None, is_gateway=False):
    """
    Heuristic-only classification based on vendor string, hostname, and
    open ports observed via nmap. This is a display guess, not a security
    determination.
    """
    vendor = (vendor or "").lower()
    hostname = (hostname or "").lower()
    ports = set(open_ports or [])

    if is_gateway or (ports & _ROUTER_HINT_PORTS and ("router" in vendor or "gateway" in hostname)):
        return "Router/Gateway"
    if ports & _PRINTER_PORTS or "printer" in vendor or "printer" in hostname:
        return "Printer"
    if any(k in hostname for k in ("iphone", "android", "redmi", "poco", "oppo", "samsung", "pixel", "oneplus")):
        return "Phone"
    if any(k in hostname for k in ("desktop", "laptop", "pc-", "-pc")):
        return "Computer"
    if any(k in hostname for k in ("chromecast", "firetv", "roku", "appletv", "smarttv")):
        return "Streaming/TV device"
    if any(k in vendor for k in ("espressif", "sonoff", "tuya", "shelly")):
        return "IoT/Smart-home device"
    return None  # Unknown - don't guess wildly


# ── Hostname resolution (best-effort, tries multiple methods) ──────────────
def resolve_hostname(ip, mac=None, timeout=1.5):
    """
    Best-effort device-name resolution for a LAN IP. Tries, in order:
      0. Static MAC override table (fastest, most reliable - from router DHCP)
      1. Reverse DNS (works if your router runs a local DNS/DHCP server
         that registers client hostnames - many home routers do this)
      2. NetBIOS name query via nmblookup (Windows/Samba devices)
      3. mDNS via avahi-resolve (many Android phones, IoT devices, printers,
         Chromecasts, etc. answer to their mDNS/Bonjour name)
    Returns None if nothing resolves - this is normal for devices that
    don't advertise a name over any of these channels.
    """
    # 0. Static override table - skip slow lookups if we already know this MAC
    if mac and mac.lower() in KNOWN_DEVICES:
        return KNOWN_DEVICES[mac.lower()]

    # 1. Reverse DNS
    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        name, _, _ = socket.gethostbyaddr(ip)
        socket.setdefaulttimeout(old_timeout)
        if name:
            return name.split('.')[0]
    except Exception:
        pass

    # 2. NetBIOS (nmblookup - part of samba-common-bin)
    if shutil.which("nmblookup"):
        try:
            out = subprocess.run(
                ["nmblookup", "-A", ip], capture_output=True, text=True, timeout=timeout + 1
            ).stdout
            m = re.search(r"^\s*(\S+)\s+<00>", out, re.MULTILINE)
            if m:
                return m.group(1)
        except Exception:
            pass

    # 3. mDNS / Bonjour (avahi-resolve - part of avahi-utils)
    if shutil.which("avahi-resolve"):
        try:
            out = subprocess.run(
                ["avahi-resolve", "-a", ip], capture_output=True, text=True, timeout=timeout + 1
            ).stdout
            parts = out.strip().split()
            if len(parts) >= 2:
                return parts[1].split('.')[0]
        except Exception:
            pass

    return None


# ── Layer-2 LAN enumeration ─────────────────────────────────────────────────
def scan_lan_arp(interface=None, timeout=30, resolve_names=True, name_timeout=1.5,
                  guess_os=True, os_timeout=2):
    """
    Run `arp-scan --localnet` and return unified device dicts.
    Requires arp-scan installed and CAP_NET_RAW (root/sudo, or setcap).

    If resolve_names=True (default), attempts to fill in a real device
    name for each host via resolve_hostname(). This adds up to
    ~name_timeout seconds per device (unless it's a known MAC, which
    resolves instantly), so a network of many hosts will take
    proportionally longer - disable if you need a fast scan.

    If guess_os=True (default), also pings each host once for a cheap
    TTL-based OS family guess and runs the vendor/hostname device-type
    heuristic. Both are best-effort and clearly labeled as guesses.
    Set guess_os=False to skip this and scan faster.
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
        hostname = resolve_hostname(ip, mac=mac, timeout=name_timeout) if resolve_names else None

        os_guess, os_ttl = (None, None)
        if guess_os:
            os_guess, os_ttl = guess_os_from_ttl(ip, timeout=os_timeout)

        device_type = classify_device_type(vendor=vendor, hostname=hostname, open_ports=None)

        payload = {"discovery": "arp-scan"}
        if os_ttl is not None:
            payload["observed_ttl"] = os_ttl

        devices.append({
            "device_key": mac,
            "protocol": "LAN",
            "ip_address": ip,
            "hostname": hostname,
            "vendor": vendor or None,
            "signal_strength": None,
            "os_guess": os_guess,
            "os_guess_method": "ttl" if os_guess else None,
            "device_type": device_type,
            "uptime_seconds": None,
            "payload": payload,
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
