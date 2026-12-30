"""Best-effort passive LAN IDS sensor using Scapy."""
from collections import defaultdict, deque
import ipaddress
import fcntl
import re
import socket
import struct
import subprocess
import threading
import time

IGNORED_SRC_IPS = set()
ALERT_COOLDOWN_SECONDS = 90
_alert_gate_lock = threading.Lock()
_alert_gate_last_seen = {}

def get_local_ips():
    """Return all currently assigned local IPv4 addresses."""
    addresses = {"127.0.0.1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addresses.add(str(ipaddress.IPv4Address(info[4][0])))
    except (OSError, ValueError):
        pass
    try:
        interfaces = socket.if_nameindex()
    except OSError:
        interfaces = []
    for _index, interface in interfaces:
        try:
            request = struct.pack("256s", interface.encode("ascii", errors="ignore")[:15])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                response = fcntl.ioctl(sock.fileno(), 0x8915, request)
            address = socket.inet_ntoa(response[20:24])
            if address != "0.0.0.0":
                addresses.add(address)
        except (OSError, struct.error):
            continue
    try:
        result = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True,
                                text=True, timeout=2, check=False)
        for address in re.findall(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})/", result.stdout):
            addresses.add(str(ipaddress.IPv4Address(address)))
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError, ValueError):
        pass
    return addresses

def should_trigger_alert(src_ip, alert_type, dst_ip=""):
    """Filter ignored/already-blocked sources and rate-limit each alert kind."""
    source = str(src_ip or "").strip()
    if source in IGNORED_SRC_IPS:
        return False
    try:
        source = str(ipaddress.ip_address(source))
    except ValueError:
        pass
    else:
        try:
            blocked = subprocess.run(
                ["iptables", "-C", "INPUT", "-s", source, "-j", "DROP"],
                capture_output=True, text=True, timeout=2, check=False,
            )
            if blocked.returncode == 0:
                return False
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass
    key = (str(alert_type or ""), source, str(dst_ip or ""))
    now = time.monotonic()
    with _alert_gate_lock:
        previous = _alert_gate_last_seen.get(key)
        if previous is not None and now - previous < ALERT_COOLDOWN_SECONDS:
            return False
        _alert_gate_last_seen[key] = now
        stale_before = now - ALERT_COOLDOWN_SECONDS * 2
        for old_key, timestamp in list(_alert_gate_last_seen.items()):
            if timestamp < stale_before:
                _alert_gate_last_seen.pop(old_key, None)
    return True


class IDSSensor:
    PORT_SCAN_THRESHOLD = 15
    PORT_SCAN_WINDOW = 5
    BURST_THRESHOLD = 12
    BURST_WINDOW = 10
    ARP_BROADCAST_THRESHOLD = 200
    ARP_BROADCAST_WINDOW = 5
    SENSITIVE_PORTS = {21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900}

    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self._lock = threading.RLock()
        self._syn_events = defaultdict(deque)
        self._syn_flood_events = defaultdict(deque)
        self._arp_ip_macs = {}
        self._arp_broadcast_events = defaultdict(deque)
        self._last_alert = {}
        self._thread = None
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._status = "starting"
        self._error_message = ""
        self._enabled = False
        self.interface = None
        self.gateway_ip = None
        self.gateway_mac = None
        self.local_ips = set()
        self.whitelist = set()
        self.trusted_ips = set()
        self.is_discovering = False
        self._discovering_count = 0
        self._local_ips_updated = 0.0
        self.configure("", "")

    @staticmethod
    def available_interfaces():
        try:
            from scapy.all import get_if_list
            return sorted(set(get_if_list()))
        except Exception:
            return []

    @property
    def status(self):
        with self._lock:
            return {"active": self._status == "active", "state": self._status,
                    "message": self._error_message or (
                        "IDS Sensor Aktif" if self._status == "active" else "IDS Sensor Nonaktif"),
                    "interface": self.interface or "", "gateway_ip": self.gateway_ip}

    def configure(self, interface="", whitelist=""):
        addresses = set()
        for value in (whitelist or "").split(","):
            value = value.strip()
            if value:
                addresses.add(str(ipaddress.ip_address(value)))
        with self._lock:
            self.configured_interface = (interface or "").strip()
            self.whitelist = addresses
            self.local_ips = get_local_ips()
            self.trusted_ips = addresses | self.local_ips

    def begin_discovery(self):
        current = get_local_ips()
        with self._lock:
            self.local_ips = current
            self.trusted_ips = self.whitelist | current
            self._local_ips_updated = time.monotonic()
            self._discovering_count += 1
            self.is_discovering = True

    def end_discovery(self):
        with self._lock:
            self._discovering_count = max(0, self._discovering_count - 1)
            self.is_discovering = self._discovering_count > 0

    def _refresh_local_ips(self):
        now = time.monotonic()
        with self._lock:
            if now - self._local_ips_updated < 1.0:
                return
            self._local_ips_updated = now
        current = get_local_ips()
        with self._lock:
            self.local_ips = current
            self.trusted_ips = self.whitelist | current

    def start(self):
        return self.start_ids()

    def start_ids(self):
        with self._lock:
            if self._thread and self._thread.is_alive():
                if self._status == "active":
                    self._enabled = True
                    return True, "IDS Sensor Aktif"
            else:
                self._enabled = True
                self._stop_event.clear()
                self._ready_event.clear()
                self._error_message = ""
                self._status = "starting"
                self._thread = threading.Thread(target=self._run, name="netsec-ids-sensor", daemon=True)
                self._thread.start()
        if not self._ready_event.wait(timeout=4):
            self.stop_ids()
            return False, "Sensor IDS belum siap; periksa interface dan hak akses packet capture."
        with self._lock:
            if self._status == "active":
                return True, "IDS Sensor Aktif"
            self._enabled = False
            return False, self._error_message or "IDS Sensor gagal diaktifkan."

    def stop_ids(self):
        with self._lock:
            self._enabled = False
            thread = self._thread
            self._status = "stopping" if thread and thread.is_alive() else "inactive"
            self._stop_event.set()
        if thread and thread.is_alive():
            thread.join(timeout=2.5)
        with self._lock:
            if not thread or not thread.is_alive():
                self._status = "inactive"
                self._thread = None
                self._error_message = ""
            return self._status == "inactive", "IDS Sensor Nonaktif"

    def get_ids_status(self):
        return self.status

    def restart(self, interface=None, whitelist=None):
        if interface is not None or whitelist is not None:
            with self._lock:
                current_interface = self.configured_interface
                current_whitelist = ",".join(sorted(self.whitelist))
            self.configure(interface if interface is not None else current_interface,
                           whitelist if whitelist is not None else current_whitelist)
        with self._lock:
            old_thread = self._thread
            should_restart = self._enabled
            self._stop_event.set()
        if old_thread and old_thread.is_alive():
            old_thread.join(timeout=2.5)
        with self._lock:
            if old_thread and old_thread.is_alive():
                self._status = "restarting"
                return False
            self._thread = None
            self._status = "inactive"
        if should_restart:
            return self.start_ids()[0]
        return True

    def _run(self):
        try:
            from scapy.all import ARP, conf, get_if_addr, getmacbyip, sniff
            with self._lock:
                self.local_ips = {"127.0.0.1"}
                for local_interface in conf.ifaces.values():
                    for address in getattr(local_interface, "ips", {}).get(4, []):
                        try:
                            self.local_ips.add(str(ipaddress.ip_address(address)))
                        except ValueError:
                            continue
                self.local_ips.update(get_local_ips())
                self.trusted_ips = self.whitelist | self.local_ips
                self._local_ips_updated = time.monotonic()
            selected = self.configured_interface
            if not selected:
                route = conf.route.route("0.0.0.0")
                selected = route[0]
                self.gateway_ip = route[2]
            else:
                try:
                    route = conf.route.route("0.0.0.0", dev=selected)
                    self.gateway_ip = route[2]
                except Exception:
                    self.gateway_ip = None
            self.interface = selected
            try:
                local_ip = get_if_addr(selected)
                if local_ip and local_ip != "0.0.0.0":
                    with self._lock:
                        self.local_ips.add(str(ipaddress.ip_address(local_ip)))
            except Exception:
                pass
            if self.gateway_ip and self.gateway_ip != "0.0.0.0":
                self.gateway_mac = getmacbyip(self.gateway_ip)
                if self.gateway_mac:
                    self._arp_ip_macs[self.gateway_ip] = str(self.gateway_mac).lower()
            while not self._stop_event.is_set():
                # timeout and stop_filter provide bounded shutdown on quiet and busy links.
                sniff(iface=selected, prn=self._inspect, filter="tcp or arp or ether broadcast",
                      store=False, promisc=True, timeout=1,
                      stop_filter=lambda _packet: self._stop_event.is_set())
                if not self._stop_event.is_set():
                    with self._lock:
                        self._status = "active"
                    self._ready_event.set()
        except Exception as exc:
            with self._lock:
                self._status = "inactive"
                if isinstance(exc, (PermissionError, OSError)):
                    self._error_message = "Butuh hak akses packet capture (jalankan dengan sudo atau setcap)"
                else:
                    self._error_message = f"IDS Sensor gagal: {exc}"
            self._ready_event.set()
        finally:
            with self._lock:
                self._status = "inactive"
            self._ready_event.set()

    def _is_whitelisted(self, source_ip):
        try:
            normalized = str(ipaddress.ip_address(source_ip))
        except ValueError:
            return False
        with self._lock:
            return normalized in self.whitelist

    def _is_local_ip(self, source_ip):
        try:
            normalized = str(ipaddress.ip_address(source_ip))
        except ValueError:
            return False
        self._refresh_local_ips()
        with self._lock:
            self.trusted_ips.update(self.local_ips)
            return normalized in self.local_ips or normalized in self.trusted_ips

    def _is_trusted_ip(self, source_ip):
        return self._is_whitelisted(source_ip) or self._is_local_ip(source_ip)

    def _inspect(self, packet):
        try:
            from scapy.all import ARP, Ether, IP, TCP, UDP
            now = time.monotonic()
            arp_source = None
            if packet.haslayer(ARP):
                arp = packet[ARP]
                if int(arp.op) in (1, 2):
                    arp_source = arp.psrc
                with self._lock:
                    suppress_local_arp = self.is_discovering
                if arp_source and self._is_local_ip(arp_source) and suppress_local_arp:
                    return
                if int(arp.op) == 2 and arp.psrc and arp.hwsrc:
                    ip_key, mac = str(arp.psrc), str(arp.hwsrc).lower()
                    virtual_mac = mac.startswith(("00:00:0c:07:ac:", "00:00:0c:9f:f", "00:05:73:a0:00:"))
                    if not virtual_mac and not self._is_trusted_ip(ip_key):
                        with self._lock:
                            previous = self._arp_ip_macs.get(ip_key)
                            self._arp_ip_macs[ip_key] = mac
                        if previous and previous != mac:
                            self._emit({
                                "subnet": _subnet(ip_key), "source_ip": ip_key,
                                "source_mac": mac, "target_ip": arp.pdst or "",
                                "target_port": "ARP", "threat_type": "ARP_SPOOFING_MITM",
                                "severity": "CRITICAL",
                                "description": f"Konflik ARP: IP {ip_key} sebelumnya dipetakan ke MAC {previous}, kini diumumkan oleh {mac}. Perubahan identitas ini dapat mengalihkan trafik dan memungkinkan penyadapan atau manipulasi komunikasi.",
                            })
                if (int(arp.op) == 2 and self.gateway_ip and arp.psrc == self.gateway_ip
                        and not self.gateway_mac):
                    with self._lock:
                        self.gateway_mac = str(arp.hwsrc).lower()
                if int(arp.op) in (1, 2) and arp.psrc:
                    self._arp_ip_macs.setdefault(str(arp.psrc), str(arp.hwsrc).lower())
            source_ip = arp_source
            is_broadcast = packet.haslayer(Ether) and str(packet[Ether].dst).lower() == "ff:ff:ff:ff:ff:ff"
            if packet.haslayer(IP):
                source_ip = packet[IP].src
                if packet.haslayer(UDP):
                    udp = packet[UDP]
                    if int(udp.sport) in {53, 67, 68, 137, 138, 5353, 1900} or int(udp.dport) in {53, 67, 68, 137, 138, 5353, 1900}:
                        return
            if (source_ip and is_broadcast or source_ip and arp_source):
                self._record_arp_broadcast(source_ip, now,
                    packet.src if hasattr(packet, "src") else "")
            if not (packet.haslayer(IP) and packet.haslayer(TCP)):
                return
            ip, tcp = packet[IP], packet[TCP]
            if self._is_whitelisted(ip.src) or self._is_local_ip(ip.src):
                return
            flags = int(tcp.flags)
            if ((flags & 0x02 and not flags & 0x10) or
                    (not flags & (0x02 | 0x10 | 0x04) and flags & (0x01 | 0x20 | 0x08))):
                self._record_syn(ip.src, ip.dst, int(tcp.dport), now,
                                 packet.src if hasattr(packet, "src") else "", flags)
        except Exception:
            # Unsupported or malformed packets must not stop packet capture.
            return

    def _record_arp_broadcast(self, source_ip, now, source_mac=""):
        try:
            parsed_ip = ipaddress.ip_address(source_ip)
        except ValueError:
            return
        with self._lock:
            suppressing_discovery = self.is_discovering
        if (not parsed_ip.is_private or self._is_trusted_ip(source_ip)
                or suppressing_discovery and self._is_local_ip(source_ip)):
            return
        with self._lock:
            events = self._arp_broadcast_events[source_ip]
            events.append(now)
            while events and now - events[0] > self.ARP_BROADCAST_WINDOW:
                events.popleft()
            count = len(events)
        if count >= self.ARP_BROADCAST_THRESHOLD:
            self._emit({"subnet": _subnet(source_ip), "source_ip": source_ip,
                "source_mac": source_mac, "target_ip": "255.255.255.255",
                "target_port": "ARP/BROADCAST", "threat_type": "ARP_BROADCAST_STORM",
                "severity": "MEDIUM",
                "description": f"Teramati {count} paket ARP/broadcast dari satu sumber dalam 5 detik, melewati ambang {self.ARP_BROADCAST_THRESHOLD}. Pola ini dapat memenuhi airtime jaringan dan mengganggu konektivitas perangkat lokal."})

    def _record_syn(self, source_ip, target_ip, port, now, source_mac="", flags=0x02):
        with self._lock:
            events = self._syn_events[source_ip]
            events.append((now, target_ip, port))
            while events and now - events[0][0] > self.BURST_WINDOW:
                events.popleft()
            snapshot = [event for event in events if now - event[0] <= self.PORT_SCAN_WINDOW
                        and event[2] <= 49151]
            auth_snapshot = [event for event in events if event[2] in self.SENSITIVE_PORTS]
        ports = {event[2] for event in snapshot}
        if len(ports) >= self.PORT_SCAN_THRESHOLD:
            target_counts = defaultdict(int)
            ports_by_target = defaultdict(set)
            for _when, dst, _port in snapshot:
                target_counts[dst] += 1
            for _when, dst, dst_port in snapshot:
                ports_by_target[dst].add(dst_port)
            primary_target = max(target_counts, key=target_counts.get)
            self._emit({"subnet": _subnet(source_ip), "source_ip": source_ip,
                "source_mac": source_mac, "target_ip": primary_target,
                "target_port": _format_port_summary(ports_by_target[primary_target]),
                "threat_type": "PORT_SCAN_RECON", "severity": "HIGH",
                "description": f"Sumber menguji {len(ports)} port TCP tujuan berbeda dalam 5 detik (inisiasi SYN/NULL/FIN/XMAS), termasuk target {primary_target}. Pola ini konsisten dengan pemetaan layanan sebelum eksploitasi."})
        sensitive = auth_snapshot
        if len(sensitive) >= self.BURST_THRESHOLD:
            target_port_counts = defaultdict(int)
            for _when, dst, dst_port in sensitive:
                target_port_counts[(dst, dst_port)] += 1
            primary_target, primary_port = max(target_port_counts, key=target_port_counts.get)
            self._emit({"subnet": _subnet(source_ip), "source_ip": source_ip,
                "source_mac": source_mac, "target_ip": primary_target,
                "target_port": str(primary_port), "threat_type": "AUTH_BRUTE_FORCE",
                "severity": "HIGH",
                "description": f"Sumber mengirim {len(sensitive)} inisiasi TCP SYN dalam 10 detik ke layanan autentikasi sensitif, termasuk {primary_target}:{primary_port}. Upaya berulang dapat menandakan percobaan menebak kredensial atau akses layanan tanpa izin."})
        if flags & 0x02 and not flags & 0x10:
            with self._lock:
                flood = self._syn_flood_events[target_ip]
                flood.append(now)
                while flood and now - flood[0] > 3:
                    flood.popleft()
                flood_count = len(flood)
            if flood_count >= 120:
                self._emit({"subnet": _subnet(source_ip), "source_ip": source_ip,
                    "source_mac": source_mac, "target_ip": target_ip, "target_port": "TCP",
                    "threat_type": "SYN_FLOOD_DOS", "severity": "CRITICAL",
                    "description": f"Teramati {flood_count} paket TCP SYN tanpa ACK menuju {target_ip} dalam 3 detik. Banjir koneksi setengah terbuka dapat menghabiskan tabel koneksi dan membuat layanan tidak tersedia."})

    def _emit(self, alert):
        key = (alert.get("threat_type"), alert.get("source_ip"), alert.get("target_ip"))
        now = time.monotonic()
        with self._lock:
            if now - self._last_alert.get(key, 0) < 90:
                return
            self._last_alert[key] = now
        self.alert_callback(alert)


def _format_port_summary(ports):
    ordered = sorted(ports)
    if not ordered:
        return "unknown"
    ranges = []
    start = previous = ordered[0]
    for port in ordered[1:]:
        if port != previous + 1:
            ranges.append(str(start) if start == previous else f"{start}-{previous}")
            start = port
        previous = port
    ranges.append(str(start) if start == previous else f"{start}-{previous}")
    return f"{', '.join(ranges)} ({len(ordered)} ports)"


def _subnet(value):
    try:
        address = ipaddress.ip_address(value)
        prefix = 24 if address.version == 4 else 64
        return str(ipaddress.ip_network(f"{value}/{prefix}", strict=False))
    except ValueError:
        return ""
