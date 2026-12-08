from collections import Counter
from scapy.all import TCP, UDP
from common import get_ip, run

protocols, sources, destinations = Counter(), Counter(), Counter()


def handle(pkt):
    ip = get_ip(pkt)
    if ip is None:
        return
    if TCP in pkt:
        protocols["TCP"] += 1
    elif UDP in pkt:
        protocols["UDP"] += 1
    elif ip.version == 4 and ip.proto == 1 or ip.version == 6 and ip.nh == 58:
        protocols["ICMP"] += 1
    else:
        protocols["Other"] += 1
    sources[ip.src] += 1
    destinations[ip.dst] += 1


def summary():
    total = sum(protocols.values())
    print(f"\nTotal IP packets: {total}")
    for name, n in protocols.most_common():
        print(f"  {name:<6}{n:>6}  {n / total:.1%}")
    for title, c in (("Top sources", sources), ("Top destinations", destinations)):
        print(title)
        for ip, n in c.most_common(5):
            print(f"  {ip}  {n}")


if __name__ == "__main__":
    run("ip or ip6", handle, summary)