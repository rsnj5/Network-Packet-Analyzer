from scapy.all import UDP
from common import get_ip, addr, run


def handle(pkt):
    ip = get_ip(pkt)
    if ip is None or UDP not in pkt:
        return
    u = pkt[UDP]
    print(f"UDP {addr(ip.src, u.sport)} -> {addr(ip.dst, u.dport)} len={u.len}")


if __name__ == "__main__":
    run("udp", handle)