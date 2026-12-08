#!/bin/bash
SCRIPT=${1:-handshake.py}
sudo -v
echo ">> Password accepted. Running ~17s, no more typing needed."
sudo ./venv/bin/python -u "$SCRIPT" > capture.log 2>&1 &
sleep 2
curl -4 -s -o /dev/null http://example.com               # clean IPv4 handshake
curl -s -o /dev/null http://example.com                  # IPv6/IPv4 race -> ABORTED
curl -4 -s -o /dev/null -m 3 http://192.168.29.1:81      # router, closed port -> REFUSED?
curl -4 -s -o /dev/null -m 5 http://example.com:81       # filtered -> INCOMPLETE
wait
cat capture.log