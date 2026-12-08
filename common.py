import argparse
from scapy.all import sniff, IP, IPv6


def get_ip(pkt):
    if IP in pkt:
        return pkt[IP]
    if IPv6 in pkt:
        return pkt[IPv6]
    return None


def addr(ip, port):
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def run(bpf, handler, summary=None):
    p = argparse.ArgumentParser()
    p.add_argument("-t", "--time", type=int, default=15, help="seconds")
    p.add_argument("-i", "--iface", help="interface, e.g. wlo1")
    a = p.parse_args()
    opts = {"iface": a.iface} if a.iface else {}
    print(f"Capturing for {a.time}s (filter: {bpf})")
    sniff(filter=bpf, prn=handler, timeout=a.time, store=False, **opts)
    if summary:
        summary()