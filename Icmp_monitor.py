from scapy.all import ICMP
from common import get_ip, run

V4 = {0: "Echo reply", 3: "Unreachable", 8: "Echo request", 11: "Time exceeded"}


def handle(pkt):
    ip = get_ip(pkt)
    if ip is None:
        return
    if ICMP in pkt:
        t = pkt[ICMP].type
        name = V4.get(t, f"type {t}")
    else:
        name = ip.payload.name
    print(f"{ip.src} -> {ip.dst}  {name}")


if __name__ == "__main__":
    run("icmp or icmp6", handle)