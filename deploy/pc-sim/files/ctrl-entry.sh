#!/bin/bash
# stand-in Telegram relay + the REAL Sentinel controller
python3 /opt/fake_relay.py &
exec python3 -m sentinel.controller
