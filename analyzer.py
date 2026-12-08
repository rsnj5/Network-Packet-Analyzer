from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS
from scapy.layers.inet6 import IPv6

packet_count = 0
BPF_FILTER = "icmp or port 53 or port 80"
ICMP_TYPES = {0: "Echo Reply", 3: "Destination Unreachable",
              8: "Echo Request", 11: "Time Exceeded"}
DNS_QTYPES = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 2: "NS"}
TCP_FLAG_NAMES = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST",
                  "P": "PSH", "U": "URG", "E": "ECE", "C": "CWR"}


def estimate_hops(ttl):
    """Guess the sender's initial TTL (32/64/128/255) and hops travelled."""
    for initial in (32, 64, 128, 255):
        if ttl <= initial:
            return initial, initial - ttl
    return None, None


def flags_to_text(flags):
    return "+".join(TCP_FLAG_NAMES.get(f, f) for f in str(flags))


def describe_dns(pkt):
    dns = pkt[DNS]
    if dns.qd is None:
        return "DNS (no question section)"
    qname = dns.qd.qname.decode(errors="ignore").rstrip(".")
    qtype = DNS_QTYPES.get(dns.qd.qtype, dns.qd.qtype)
    if dns.qr == 0:
        return f"Query    {qname} (type {qtype})"
    answers = []
    for i in range(dns.ancount):
        rr = dns.an[i]
        if rr.type in (1, 28):
            answers.append(str(rr.rdata))
    result = ", ".join(answers) if answers else "no A/AAAA answers"
    return f"Response {qname} -> {result} (rcode={dns.rcode})"


def handle_packet(pkt):
    global packet_count
    packet_count += 1
    n = packet_count

    # ---------- Network layer ----------
    if IP in pkt:
        ip = pkt[IP]
        src, dst, ttl = ip.src, ip.dst, ip.ttl
        initial, hops = estimate_hops(ttl)
        l3 = (f"IPv4 ttl={ttl} (~{hops} hops, init {initial}) "
              f"id={ip.id} ipflags={ip.flags} len={ip.len}")
    elif IPv6 in pkt:
        ip6 = pkt[IPv6]
        src, dst = ip6.src, ip6.dst
        l3 = f"IPv6 hlim={ip6.hlim} flow={ip6.fl} len={ip6.plen}"
    else:
        print(f"[{n}] Non-IP: {pkt.summary()}")
        return

    # ---------- Transport / application layer ----------
    if pkt.haslayer(DNS):
        l4 = pkt[UDP] if pkt.haslayer(UDP) else pkt[TCP]
        detail = f"DNS  {src}:{l4.sport} -> {dst}:{l4.dport} | {describe_dns(pkt)}"
    elif pkt.haslayer(TCP):
        t = pkt[TCP]
        detail = (f"TCP  {src}:{t.sport} -> {dst}:{t.dport} | "
                  f"flags={flags_to_text(t.flags)} seq={t.seq} ack={t.ack} win={t.window}")
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        detail = f"UDP  {src}:{u.sport} -> {dst}:{u.dport} | udp_len={u.len}"
    elif pkt.haslayer(ICMP):
        ic = pkt[ICMP]
        name = ICMP_TYPES.get(ic.type, f"type {ic.type}")
        extra = f" id={ic.id} seq={ic.seq}" if ic.type in (0, 8) else ""
        detail = f"ICMP {src} -> {dst} | {name} (type={ic.type}, code={ic.code}){extra}"
    else:
        detail = f"OTHER {src} -> {dst}"

    print(f"[{n}] {detail}")
    print(f"     {l3}")


if __name__ == "__main__":
    print("Capturing 30 packets... (Ctrl+C to stop)")
    sniff(filter=BPF_FILTER or None, prn=handle_packet, timeout=25, store=False)