from scapy.all import DNS
from common import get_ip, run


def handle(pkt):
    ip = get_ip(pkt)
    if ip is None or DNS not in pkt:
        return
    d = pkt[DNS]
    if not d.qd:
        return
    name = d.qd[0].qname.decode(errors="replace")
    kind = "response" if d.qr else "query"
    extra = f" rcode={d.rcode} answers={d.ancount}" if d.qr else f" type={d.qd[0].qtype}"
    print(f"{ip.src} -> {ip.dst}  {kind} {name}{extra}")


if __name__ == "__main__":
    run("udp port 53", handle)