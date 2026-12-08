# Network Packet Analyzer
Install: `pip install scapy`

Run with root rights from this folder:
`sudo venv/bin/python tcp_handshake.py -t 30`
(use the path to your own venv)

Scripts: tcp_handshake.py, udp_monitor.py, Icmp_monitor.py, dns_monitor.py, Traffic_stats.py

dns_monitor.py reads plain DNS over UDP port 53 only. Capture only on networks you are allowed to monitor.