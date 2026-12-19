#!/bin/bash
# Build tunnel t1 (frontend <-> middleware) from the laptop. Steps 1-3 of UAT-SETUP.md section 11.
#
#   frontend  : strongSwan on UDP 443 in USER SPACE (kernel-libipsec, TUN card ipsec0): its -kvm kernel has
#               no xfrm cards and keeps the Dirty Frag block on esp4/xfrm_user. 172.31.1.1 on a dummy card
#               ipsec-t1, leak guards so nothing to/from 172.31.1.2 bypasses ipsec0;
#               t1.conf that only WAITS to be dialled (remote_addrs = %any): it never holds the middleware's IP.
#   middleware: card ipsec-t1 (172.31.1.2), added WITHOUT recreating the running t2 card,
#               t1.conf that DIALS the frontend, then a ping through the tunnel.
#
# t1 is never cut by the kill switch. This script changes NO firewall and NO nginx (steps 4-6 are separate).
# It does not restart strongSwan on the middleware (t2 stays up), and never reboots anything.
#
# The T1 key: typed hidden (or T1_KEY in the environment). Press Enter on an empty prompt to generate a new one;
# it is shown ONCE so you can save it in the password manager as T1. The key travels over SSH stdin only:
# it is written nowhere except the two t1.conf files (mode 600) and never appears in a command line.
# SSH asks for each server's root password. Safe to run again (it skips what is already there).
#
# Run: bash deploy/uat/setup_t1.sh
set -euo pipefail
FE=203.0.113.10      # frontend
MW=203.0.113.20      # middleware (gateway)
MW_CARD=enp6s18

K="${T1_KEY:-}"
if [ -z "$K" ]; then
    read -rsp "T1 key (64 hex, no 0x; Enter = generate a new one): " K; echo
    if [ -z "$K" ]; then
        K=$(openssl rand -hex 32)
        echo
        echo "NEW T1 key (save it in the password manager as T1 now; it is not stored anywhere else):"
        echo "    $K"
        read -rp "Saved it? Type yes to go on: " ok; [ "$ok" = yes ] || { echo "stopped, nothing changed"; exit 1; }
        clear 2>/dev/null || true
    fi
fi
[[ "$K" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "that is not a 64-hex key"; exit 1; }

run() {  # run <host> <script text>: script (with the key in it) goes over stdin, never to disk or argv
    ssh -o ConnectTimeout=10 root@"$1" 'bash -s' <<<"$2"
}

# ---------------------------------------------------------------- 1+2. frontend
echo "== 1/3 frontend: checks, user-space strongSwan, t1 address + leak guards, t1.conf (responder)"
run "$FE" "$(cat <<OUTER
set -eu
K='$K'
MYIP=$FE
$(cat <<'FE_SCRIPT'
say() { echo "   [frontend] $*"; }
IFACE=$(ip route show default | awk '{print $5; exit}')
ip -4 -br addr show dev "$IFACE" | grep -qw "$MYIP" || { say "STOP: $MYIP is not on $IFACE (NAT?)"; exit 1; }
if ss -ulpnH | grep -E ':443\b' | grep -vq charon; then say "STOP: something else uses UDP 443:"; ss -ulpn | grep ':443 '; exit 1; fi
if ip -4 addr | grep 172.31. | grep -vq ipsec-t1; then say "STOP: 172.31.x is already used here:"; ip -4 addr | grep 172.31.; exit 1; fi
# firewall: report only, never changed by this script
pol=$(iptables -S INPUT 2>/dev/null | awk '/^-P INPUT/{print $3}' || true)
if [ "$pol" = DROP ] && ! iptables -S INPUT | grep -q -- '-p udp .*--dport 443 .*ACCEPT'; then
    say "STOP: iptables INPUT drops by default and has no UDP 443 accept. Add: iptables -I INPUT -p udp --dport 443 -j ACCEPT"; exit 1; fi
if command -v ufw >/dev/null && ufw status | grep -q 'Status: active' && ! ufw status | grep -qE '^443(/udp)? .*ALLOW'; then
    say "STOP: ufw is active and does not allow 443/udp"; exit 1; fi
say "checks OK (card $IFACE, firewall policy ${pol:-none})"

# This frontend runs the cut-down "-kvm" kernel 5.15.0-1113, which is NOT fixed for Dirty Frag
# (CVE-2026-43284 / -43500). /etc/modprobe.d/dirtyfrag.conf therefore blocks esp4, esp6, xfrm_user, xfrm_algo
# and rxrpc, and that block MUST STAY. So t1 does IPsec in USER SPACE here (strongSwan kernel-libipsec):
# charon encrypts itself and hands the clear traffic to a TUN card "ipsec0"; no esp4/xfrm module is used.
# 172.31.1.1 lives on a dummy card "ipsec-t1"; charon routes 172.31.1.2 into ipsec0 while t1 is up.
# libcharon-extra-plugins also brings a dhcp plugin that binds UDP 68 (the server's own DHCP client port): off.
# Leak guards drop any traffic to/from the middleware's tunnel address that does not go through ipsec0.
# The middleware side is unchanged (kernel IPsec, xfrm card, if_id 1); the two sides do not need to match.
if lsmod | grep -qE '^(esp4|xfrm_user) '; then say "NOTE: esp4/xfrm_user are loaded, not expected with the Dirty Frag block"; fi
for f in /etc/modprobe.d/dirtyfrag.conf; do [ -f $f ] && say "Dirty Frag block present and kept ($f)"; done
pk=""
command -v swanctl >/dev/null || pk="charon-systemd strongswan-swanctl libstrongswan-standard-plugins"
[ -f /usr/lib/ipsec/plugins/libstrongswan-kernel-libipsec.so ] || pk="$pk libcharon-extra-plugins"
command -v iptables >/dev/null || pk="$pk iptables"
if [ -n "$pk" ]; then
    say "installing:$pk"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $pk >/dev/null
fi
[ -f /usr/lib/ipsec/plugins/libstrongswan-kernel-libipsec.so ] || { say "STOP: kernel-libipsec plugin not found"; exit 1; }
[ -c /dev/net/tun ] || { say "STOP: no /dev/net/tun"; exit 1; }
rm -f /etc/modules-load.d/sentinel-ipsec.conf             # from an earlier attempt: never load xfrm_user/esp4 here
echo dummy > /etc/modules-load.d/sentinel-t1.conf; modprobe dummy

# the t1 address first (charon needs it as the route source), then strongSwan
cat > /etc/systemd/system/sentinel-xfrm.service <<'EOF'
[Unit]
Description=Sentinel tunnel address t1 (user-space IPsec: this kernel keeps the Dirty Frag module block)
After=network-online.target
Wants=network-online.target
Before=strongswan.service nginx.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=-/sbin/ip link del ipsec-t1
ExecStart=/sbin/ip link add ipsec-t1 type dummy
ExecStart=/sbin/ip addr add 172.31.1.1/32 dev ipsec-t1
ExecStart=/sbin/ip link set ipsec-t1 up
ExecStart=/bin/sh -c 'iptables -C OUTPUT -d 172.31.1.2 ! -o ipsec0 -j DROP 2>/dev/null || iptables -I OUTPUT -d 172.31.1.2 ! -o ipsec0 -j DROP'
ExecStart=/bin/sh -c 'iptables -C INPUT -s 172.31.1.2 ! -i ipsec0 -j DROP 2>/dev/null || iptables -I INPUT -s 172.31.1.2 ! -i ipsec0 -j DROP'
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload; systemctl enable sentinel-xfrm >/dev/null 2>&1
systemctl restart sentinel-xfrm
ip -br addr show ipsec-t1 | grep -q 172.31.1.1 || { say "STOP: address 172.31.1.1 not up"; exit 1; }
[ "$(iptables -S | grep -c 'ipsec0 -j DROP')" = 2 ] || { say "STOP: leak guards missing"; exit 1; }
say "address 172.31.1.1 on ipsec-t1 (dummy), leak guards on"

want=$'charon {\n    port_nat_t = 443\n    install_routes = yes\n    plugins {\n        kernel-libipsec {\n            load = yes\n        }\n        dhcp {\n            load = no\n        }\n    }\n}'
if [ "$(cat /etc/strongswan.d/zz-sentinel.conf 2>/dev/null)" != "$want" ] || ! systemctl is-active --quiet strongswan; then
    printf '%s\n' "$want" > /etc/strongswan.d/zz-sentinel.conf
    systemctl enable strongswan >/dev/null 2>&1; systemctl restart strongswan || true; sleep 3
fi
if ! systemctl is-active --quiet strongswan; then
    say "STOP: strongswan is not running. Last log lines:"; journalctl -u strongswan -n 15 --no-pager | sed 's/^/      /'; exit 1; fi
ss -ulpnH | grep charon | grep -q ':443\b' || { say "STOP: charon is not on UDP 443"; exit 1; }
swanctl --stats 2>/dev/null | grep -q kernel-libipsec || { say "STOP: kernel-libipsec not loaded"; exit 1; }
ip link show ipsec0 >/dev/null 2>&1 || { say "STOP: TUN card ipsec0 missing"; exit 1; }
swanctl --list-algs 2>/dev/null | grep -q AES_GCM || { say "STOP: AES_GCM missing"; exit 1; }
say "strongSwan on UDP 443, user-space IPsec (kernel-libipsec, card ipsec0)"

umask 077
cat > /etc/swanctl/conf.d/t1.conf <<EOF
# Tunnel t1: frontend <-> middleware. The middleware dials in; this side accepts %any. Never cut by the kill switch.
connections {
  t1 {
    version = 2
    remote_addrs = %any
    encap = yes
    proposals = aes256gcm16-prfsha384-ecp384
    dpd_delay = 30s
    local {
      auth = psk
      id = frontend.t1
    }
    remote {
      auth = psk
      id = gateway.t1
    }
    children {
      t1-child {
        local_ts = 172.31.1.1/32
        remote_ts = 172.31.1.2/32
        esp_proposals = aes256gcm16-ecp384
        start_action = none
        dpd_action = clear
        close_action = none
      }
    }
  }
}
secrets {
  ike-t1 {
    id-a = gateway.t1
    id-b = frontend.t1
    secret = 0x$K
  }
}
EOF
unset K
swanctl --load-all >/dev/null 2>&1
swanctl --list-conns 2>/dev/null | grep -q '^t1:' || { say "STOP: t1 did not load"; exit 1; }
say "t1.conf loaded (waiting for the middleware to dial)"
FE_SCRIPT
)
OUTER
)"

# ---------------------------------------------------------------- 3. middleware
echo "== 2/3 middleware: card ipsec-t1 (t2 untouched), t1.conf (dials the frontend)"
run "$MW" "$(cat <<OUTER
set -eu
K='$K'
say() { echo "   [middleware] \$*"; }
t2before=\$(swanctl --list-sas --ike t2 2>/dev/null | grep -c ESTABLISHED || true)
ip -br link show $MW_CARD >/dev/null || { say "STOP: no card $MW_CARD"; exit 1; }
if ! ip link show ipsec-t1 >/dev/null 2>&1; then
    ip link add ipsec-t1 type xfrm dev $MW_CARD if_id 1
    ip addr add 172.31.1.2 peer 172.31.1.1/32 dev ipsec-t1
    ip link set ipsec-t1 mtu 1400 up
fi
say "card ipsec-t1 = \$(ip -4 -br addr show ipsec-t1 | awk '{print \$3}')"
U=/etc/systemd/system/sentinel-xfrm.service
if ! grep -q ipsec-t1 \$U; then
    cp \$U /root/sentinel-xfrm.service.before-t1
    sed -i 's|^\[Install\]|ExecStart=-/sbin/ip link del ipsec-t1\nExecStart=/sbin/ip link add ipsec-t1 type xfrm dev $MW_CARD if_id 1\nExecStart=/sbin/ip addr add 172.31.1.2 peer 172.31.1.1/32 dev ipsec-t1\nExecStart=/sbin/ip link set ipsec-t1 mtu 1400 up\n[Install]|' \$U
    systemctl daemon-reload      # boot file only; the unit is NOT restarted (that would recreate the t2 card)
fi
[ "\$(grep -c ipsec-t1 \$U)" = 4 ] || { say "STOP: \$U has \$(grep -c ipsec-t1 \$U) t1 lines, expected 4"; exit 1; }
say "boot unit has the t1 card (backup /root/sentinel-xfrm.service.before-t1)"

umask 077
cat > /etc/swanctl/conf.d/t1.conf <<EOF
# Tunnel t1: middleware -> frontend. This side dials. Never cut by the kill switch.
connections {
  t1 {
    version = 2
    local_addrs = $MW
    remote_addrs = $FE
    remote_port = 443
    local_port = 443
    keyingtries = 0
    encap = yes
    proposals = aes256gcm16-prfsha384-ecp384
    dpd_delay = 30s
    local {
      auth = psk
      id = gateway.t1
    }
    remote {
      auth = psk
      id = frontend.t1
    }
    children {
      t1-child {
        local_ts = 172.31.1.2/32
        remote_ts = 172.31.1.1/32
        if_id_in = 1
        if_id_out = 1
        esp_proposals = aes256gcm16-ecp384
        start_action = start
        dpd_action = restart
        close_action = start
      }
    }
  }
}
secrets {
  ike-t1 {
    id-a = gateway.t1
    id-b = frontend.t1
    secret = 0x\$K
  }
}
EOF
unset K
swanctl --load-all >/dev/null 2>&1
# start_action = start already dials at load: wait for it first, so an extra --initiate does not make a duplicate CHILD_SA
for i in 1 2 3 4 5 6 7 8 9 10; do swanctl --list-sas --ike t1 2>/dev/null | grep -q ESTABLISHED && break; sleep 1; done
swanctl --list-sas --ike t1 2>/dev/null | grep -q ESTABLISHED || swanctl --initiate --child t1-child --timeout 20 >/dev/null 2>&1 || true
sleep 1
if swanctl --list-sas --ike t1 2>/dev/null | grep -q ESTABLISHED; then say "t1 ESTABLISHED"; else say "t1 NOT up: check the key and UDP 443 on the frontend"; fi
if ping -c3 -W2 -q 172.31.1.1 >/dev/null; then say "ping 172.31.1.1 through t1: OK"; else say "ping 172.31.1.1: no answer"; fi
t2after=\$(swanctl --list-sas --ike t2 2>/dev/null | grep -c ESTABLISHED || true)
say "t2 ESTABLISHED before/after: \$t2before/\$t2after"
OUTER
)"
unset K

# ---------------------------------------------------------------- check
echo "== 3/3 site still answers through the frontend (unchanged path, nginx not touched)"
curl -s -m 10 http://$FE/api/method/ping; echo
echo "Done. Next: UAT-SETUP.md section 11, step 4 (middleware firewall + nginx tunnel endpoint)."
