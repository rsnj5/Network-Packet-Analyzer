import time
from scapy.all import sniff, TCP, IP
from scapy.layers.inet6 import IPv6

BPF_FILTER = "tcp port 80 or tcp port 81"
CAPTURE_SECONDS = 15

# key = (client_ip, client_port, server_ip, server_port)
flows = {}


def get_ip(pkt):
    if IP in pkt:
        return pkt[IP]
    if IPv6 in pkt:
        return pkt[IPv6]
    return None


def addr(ip, port):
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def fmt(key):
    cip, cp, sip, sp = key
    return f"{addr(cip, cp)} -> {addr(sip, sp)}"


def handle_packet(pkt):
    ip = get_ip(pkt)
    if ip is None or TCP not in pkt:
        return

    t = pkt[TCP]
    flags = str(t.flags)
    now = float(pkt.time)
    src, dst, sport, dport = ip.src, ip.dst, t.sport, t.dport

    # Step 1: SYN (client -> server)
    if flags == "S":
        key = (src, sport, dst, dport)
        flow = flows.get(key)
        if flow and flow["state"] == "SYN_SENT":
            flow["syn_count"] += 1
            print(f"[RETRY]  SYN retransmit #{flow['syn_count']}  {fmt(key)}")
        else:
            flows[key] = {"state": "SYN_SENT", "client_isn": t.seq,
                          "server_isn": None, "t_syn": now,
                          "t_synack": None, "t_ack": None, "syn_count": 1}
            print(f"[1/3]    SYN          {fmt(key)}")
        return

    # Step 2: SYN-ACK (server -> client), so the key is reversed
    if flags == "SA":
        key = (dst, dport, src, sport)
        flow = flows.get(key)
        if flow and flow["state"] == "SYN_SENT" and t.ack == flow["client_isn"] + 1:
            flow["state"] = "SYN_ACK"
            flow["server_isn"] = t.seq
            flow["t_synack"] = now
            print(f"[2/3]    SYN-ACK      {fmt(key)}")
        return

       # RST: work out WHO sent it
    if "R" in flags:
        # sent by the server (reverse key) while we were waiting for SYN-ACK
        key = (dst, dport, src, sport)
        flow = flows.get(key)
        if flow and flow["state"] == "SYN_SENT":
            flow["state"] = "REFUSED"
            print(f"[RST]    Refused by server (port closed)  {fmt(key)}")
            return
        # sent by the client after the SYN-ACK
        key = (src, sport, dst, dport)
        flow = flows.get(key)
        if flow and flow["state"] in ("SYN_SENT", "SYN_ACK"):
            flow["state"] = "ABORTED"
            print(f"[RST]    Aborted by client  {fmt(key)}")
        return

    # Step 3: final ACK (client -> server)
    if "A" in flags and "S" not in flags:
        key = (src, sport, dst, dport)
        flow = flows.get(key)
        if flow and flow["state"] == "SYN_ACK" and t.ack == flow["server_isn"] + 1:
            flow["state"] = "ESTABLISHED"
            flow["t_ack"] = now
            hs_ms = (now - flow["t_syn"]) * 1000
            print(f"[3/3]    ACK          {fmt(key)}  -> ESTABLISHED "
                  f"(handshake {hs_ms:.1f} ms)")


def print_summary():
    print("\n=== Handshake summary ===")
    if not flows:
        print("No TCP handshakes observed.")
        return

    labels = {
        "ESTABLISHED": "complete",
        "SYN_SENT": "INCOMPLETE: no SYN-ACK (host down, filtered, or packets dropped)",
        "SYN_ACK": "HALF-OPEN: SYN-ACK seen but no final ACK",
        "REFUSED": "REFUSED: server sent RST (port closed)",
        "ABORTED": "ABORTED: client sent RST after SYN-ACK (app gave up or lost a race)",
    }
    counts = {}
    for key, f in flows.items():
        counts[f["state"]] = counts.get(f["state"], 0) + 1
        extra = ""
        if f["state"] == "ESTABLISHED":
            extra = f" [{(f['t_ack'] - f['t_syn']) * 1000:.1f} ms]"
        elif f["syn_count"] > 1:
            extra = f" [{f['syn_count']} SYNs sent]"
        print(f"  {fmt(key)}  {labels[f['state']]}{extra}")

    print("\nTotals:", ", ".join(f"{k}={v}" for k, v in counts.items()))
if __name__ == "__main__":
    print(f"Watching TCP handshakes for {CAPTURE_SECONDS}s (filter: {BPF_FILTER})")
    sniff(filter=BPF_FILTER, prn=handle_packet, timeout=CAPTURE_SECONDS, store=False)
    print_summary()