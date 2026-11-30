"""Optional local packet capture powered by Scapy."""
from datetime import datetime
from queue import Queue
from threading import Event, Lock, Thread
import socket
import pandas as pd

from analytics import classify_protocol


def get_local_ips():
    addresses = {"127.0.0.1"}
    try:
        import psutil
        for values in psutil.net_if_addrs().values():
            addresses.update(a.address for a in values if getattr(a, "family", None) == socket.AF_INET)
    except Exception:
        pass
    try:
        addresses.add(socket.gethostbyname(socket.gethostname()))
    except OSError:
        pass
    return addresses


def packet_to_record(packet, local_ips=None):
    """Extract packet metadata only; raw payloads are not stored."""
    from scapy.all import ARP, DNS, IP, IPv6, TCP, UDP, ICMP
    local_ips = local_ips or get_local_ips()
    source = destination = "Unknown"
    sport = dport = 0
    transport = "Other"
    if packet.haslayer(IP):
        source, destination = packet[IP].src, packet[IP].dst
    elif packet.haslayer(IPv6):
        source, destination = packet[IPv6].src, packet[IPv6].dst
    elif packet.haslayer(ARP):
        source, destination, transport = packet[ARP].psrc, packet[ARP].pdst, "ARP"
    if packet.haslayer(TCP):
        sport, dport, transport = int(packet[TCP].sport), int(packet[TCP].dport), "TCP"
    elif packet.haslayer(UDP):
        sport, dport, transport = int(packet[UDP].sport), int(packet[UDP].dport), "UDP"
    elif packet.haslayer(ICMP):
        transport = "ICMP"
    protocol = classify_protocol(sport, dport, transport)
    info = packet.summary()
    if packet.haslayer(DNS):
        try:
            question = packet[DNS].qd.qname.decode(errors="replace").rstrip(".")
            info = f"DNS query: {question}" if question else info
        except Exception:
            pass
    direction = "Upload" if source in local_ips else ("Download" if destination in local_ips else "Other")
    return {
        "timestamp": datetime.fromtimestamp(float(packet.time)), "source_ip": source,
        "destination_ip": destination, "protocol": protocol, "length": int(len(packet)),
        "direction": direction, "source_port": sport, "destination_port": dport, "info": info[:220],
    }


class CaptureController:
    """Sniff on a background thread and publish packet events through a queue."""
    def __init__(self):
        self.events = Queue()
        self._stop = Event()
        self._lock = Lock()
        self._thread = None
        self.interface = None

    @property
    def running(self):
        return bool(self._thread and self._thread.is_alive() and not self._stop.is_set())

    def start(self, interface=None):
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self.interface = None if interface in (None, "", "default") else interface
            self._thread = Thread(target=self._run, daemon=True, name="packet-capture")
            self._thread.start()

    def _run(self):
        try:
            from scapy.all import sniff
            local_ips = get_local_ips()
            self.events.put(("status", "Capturing packets"))
            def on_packet(packet):
                try:
                    self.events.put(("packet", packet_to_record(packet, local_ips)))
                except Exception as exc:
                    self.events.put(("warning", str(exc)))
            while not self._stop.is_set():
                sniff(iface=self.interface, prn=on_packet, store=False, timeout=1)
        except Exception as exc:
            self.events.put(("error", f"{exc}. Check Scapy, Npcap/libpcap, interface name and packet-capture permissions."))
        finally:
            self.events.put(("status", "Stopped"))

    def stop(self):
        self._stop.set()
