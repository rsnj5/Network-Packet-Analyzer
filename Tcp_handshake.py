from scapy.all import TCP
from common import get_ip, addr, run

SYN, RST, ACK = 0x02, 0x04, 0x10
flows = {}  # (client, cport, server, sport) -> info


def next_seq(n):
    return (n + 1) & 0xFFFFFFFF


def show(tag, k):
    print(f"{tag:<9}{addr(k[0], k[1])} -> {addr(k[2], k[3])}")


def handle(pkt):
    ip = get_ip(pkt)
    if ip is None or TCP not in pkt:
        return
    t = pkt[TCP]
    f = int(t.flags)
    key = (ip.src, t.sport, ip.dst, t.dport)
    rev = (ip.dst, t.dport, ip.src, t.sport)
    now = float(pkt.time)

    if f & RST:
        if rev in flows and flows[rev]["state"] == "SYN_SENT":
            flows[rev]["state"] = "REFUSED"
            show("REFUSED", rev)
        elif key in flows and flows[key]["state"] in ("SYN_SENT", "SYN_ACK"):
            seen = flows[key]["state"] == "SYN_ACK"
            flows[key]["state"] = "ABORTED_AFTER_SYNACK" if seen else "ABORTED_BEFORE_SYNACK"
            show("ABORTED", key)
    elif f & SYN and not f & ACK:
        flow = flows.get(key)
        if flow and flow["isn"] == t.seq:
            flow["syns"] += 1
            show("RETRY", key)
        else:
            flows[key] = {"state": "SYN_SENT", "isn": t.seq, "t": now, "syns": 1, "ms": None}
            show("SYN", key)
    elif f & SYN:
        flow = flows.get(rev)
        if flow and flow["state"] == "SYN_SENT" and t.ack == next_seq(flow["isn"]):
            flow["state"] = "SYN_ACK"
            flow["server_isn"] = t.seq
            show("SYN-ACK", rev)
    elif f & ACK:
        flow = flows.get(key)
        if flow and flow["state"] == "SYN_ACK" and t.ack == next_seq(flow["server_isn"]):
            flow["state"] = "ESTABLISHED"
            flow["ms"] = (now - flow["t"]) * 1000
            show("ACK", key)


def summary():
    print("\n=== Handshake summary ===")
    for k, v in flows.items():
        ms = f" {v['ms']:.1f} ms" if v["ms"] is not None else ""
        show("", k)
        print(f"         {v['state']}, SYNs={v['syns']}{ms}")


if __name__ == "__main__":
    run("tcp", handle, summary)