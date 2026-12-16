#!/bin/bash
# a2-gateway.sh - turn this laptop into the gateway of the home network
# and capture what passes through it. Run it on the Ubuntu live session
# booted from the Ventoy stick. The data goes to the folder a2-data next
# to this script, on the stick, where Windows can read it later.
#
#   sudo bash a2-gateway.sh install   Zeek, Suricata (+ rules), dnsmasq
#   sudo bash a2-gateway.sh start     become DHCP/DNS server and gateway
#   sudo bash a2-gateway.sh capture   start Zeek, Suricata, pcap ring
#   sudo bash a2-gateway.sh status    what runs, devices, disk use
#   sudo bash a2-gateway.sh stop      end the capture, no more leases
#   sudo bash a2-gateway.sh finish    give the network back
#
# With a switch that mirrors the home's traffic to a cable port of the
# laptop, there is no "start" or "finish": only
#   sudo MIRROR=<that interface> bash a2-gateway.sh capture   (and stop)
#
# Before "start": switch OFF the DHCP server of the home router.
# After  "stop" : switch it ON again, wait $LEASE (or reconnect every
#                 device to the Wi-Fi), then "finish".
set -euo pipefail

HERE=$(dirname "$(readlink -f "$0")")
DATA=${DATA:-$HERE/a2-data}    # on the stick (exFAT)
DNSM=/var/lib/a2               # dnsmasq runs as its own user: not exFAT
LEASE=${LEASE:-30m}            # short leases: quick recovery
RING_MB=${RING_MB:-1000}       # size of each pcap file
RING_FILES=${RING_FILES:-20}   # pcap files kept (20 x 1000 MB)

MIRROR=${MIRROR:-}             # interface on a switch's mirror port
if [ -n "$MIRROR" ]; then
    IF=$MIRROR
else
    # the interface with the default route, its address and network
    IF=$(ip route show default | awk '{print $5; exit}')
    GW=$(ip route show default | awk '{print $3; exit}')
    CIDR=$(ip -4 -o addr show dev "$IF" | awk '{print $4; exit}')
    ME=${CIDR%/*}
    read -r NET FIRST LAST < <(python3 - "$CIDR" <<'EOF'
import ipaddress, sys
n = ipaddress.ip_interface(sys.argv[1]).network
h = list(n.hosts())
print(n, h[len(h) * 3 // 5], h[len(h) * 19 // 20])
EOF
)
fi

install() {
    export DEBIAN_FRONTEND=noninteractive
    # Zeek is not in Ubuntu: the Zeek project's own repository
    repo=download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04
    wget -qO- "https://$repo/Release.key" |
        gpg --dearmor --yes -o /etc/apt/keyrings/zeek.gpg
    echo "deb [signed-by=/etc/apt/keyrings/zeek.gpg] http://$repo/ /" \
        > /etc/apt/sources.list.d/zeek.list
    apt-get update -qq
    apt-get install -y -qq zeek suricata dnsmasq tcpdump > /dev/null
    # the packaged services would start on the wrong interface
    systemctl disable -q --now dnsmasq suricata 2>/dev/null || true
    suricata-update -q --no-test 2>&1 | tail -1   # ET Open rules
    /opt/zeek/bin/zeek --version
    suricata -V
}

start() {
    echo "interface $IF, this laptop $ME"
    echo "home router $GW, network $NET"
    mkdir -p "$DATA" "$DNSM"
    chown dnsmasq "$DNSM"
    # keep the current address and route, but as fixed values: from now
    # on nobody else gives out leases
    nmcli -g NAME,DEVICE con show --active |
        awk -F: -v i="$IF" '$2==i{print $1}' > "$DNSM/connection"
    con=$(cat "$DNSM/connection")
    nmcli con mod "$con" ipv4.method manual ipv4.addresses "$CIDR" \
        ipv4.gateway "$GW" ipv4.dns "$GW"
    nmcli con up "$con" > /dev/null

    # let the kernel, not the network card, fill in the checksums
    ethtool -K "$IF" tx off > /dev/null 2>&1 || true

    # forward packets; never tell a device to go straight to the router
    sysctl -q -w net.ipv4.ip_forward=1
    sysctl -q -w net.ipv4.conf.all.send_redirects=0
    sysctl -q -w "net.ipv4.conf.$IF.send_redirects=0"

    # NAT: the answers come back to the laptop instead of going straight
    # to the device, so both directions pass through here
    nft -f - <<EOF
table ip a2 {
  chain postrouting {
    type nat hook postrouting priority 100;
    oifname "$IF" ip saddr $NET ip daddr != $NET masquerade
  }
}
EOF

    # DHCP and DNS for the home: this laptop is gateway and DNS server
    cat > /etc/dnsmasq.d/a2.conf <<EOF
interface=$IF
bind-interfaces
listen-address=$ME
no-resolv
server=$GW
dhcp-authoritative
dhcp-range=$FIRST,$LAST,$LEASE
dhcp-option=option:router,$ME
dhcp-option=option:dns-server,$ME
dhcp-leasefile=$DNSM/dnsmasq.leases
log-queries
log-dhcp
log-facility=$DNSM/dnsmasq.log
EOF
    systemctl restart dnsmasq
    echo "gateway ready: leases $FIRST-$LAST ($LEASE)."
    echo "Devices join as they renew (or reconnect them to the Wi-Fi)."
}

capture() {
    # a new folder for each capture: a second "capture" (after a restart,
    # for example) never overwrites the first one
    RUN="$DATA/capture-$(date -u +%Y%m%d-%H%M)"
    mkdir -p "$RUN/zeek" "$RUN/suricata" "$RUN/pcap" "$DNSM"
    echo "$RUN" > "$DNSM/run"
    # each conversation crosses this interface twice: device<->laptop,
    # and after NAT laptop<->Internet. Keep the leg with the real device
    # address (with the DNS questions to this laptop); leave out the NAT
    # leg and this laptop's own questions to the router
    if [ -n "$MIRROR" ]; then
        # a mirror port only carries copies: take everything, and keep
        # NetworkManager away from it
        nmcli device set "$IF" managed no 2> /dev/null || true
        ip link set "$IF" up promisc on
        F="ip or ip6 or arp"
    else
        F="not ((src host $ME and not dst net $NET)"
        F="$F or (dst host $ME and not src net $NET)"
        F="$F or (host $ME and host $GW))"
    fi

    # -C: forwarded packets are captured before the card fills in their
    # checksum; without -C Zeek would discard them
    cd "$RUN/zeek"                     # Zeek writes its logs here
    nohup /opt/zeek/bin/zeek -C -i "$IF" -f "$F" \
        local policy/protocols/conn/mac-logging LogAscii::use_json=T \
        < /dev/null > zeek.out 2>&1 &
    cd "$HERE"

    nohup suricata -i "$IF" -l "$RUN/suricata" -k none "$F" \
        < /dev/null > "$RUN/suricata/suricata.out" 2>&1 &

    # -Z root: tcpdump would switch to its own user, which may not write
    # to the stick
    nohup tcpdump -i "$IF" -n -s 0 -Z root -C "$RING_MB" \
        -W "$RING_FILES" -w "$RUN/pcap/home.pcap" "$F" \
        < /dev/null > "$RUN/pcap/tcpdump.out" 2>&1 &

    # bytes received by the interface each minute. Every byte of the
    # home enters the laptop once (uploads from the devices, downloads
    # from the router), so this is the total traffic of the home.
    # While it runs, ask the system not to sleep (idle, lid closed)
    nohup systemd-inhibit --what=sleep:idle:handle-lid-switch \
        --who=a2-gateway --why="home capture running" --mode=block \
        bash -c "f=/sys/class/net/$IF/statistics/rx_bytes
        echo time,bytes > $RUN/traffic.csv
        last=\$(cat \$f)
        while sleep 60; do
            now=\$(cat \$f)
            echo \$(date -u +%FT%TZ),\$((now - last)); last=\$now
        done >> $RUN/traffic.csv" < /dev/null > /dev/null 2>&1 &
    sleep 3
    status
}

status() {
    echo "== capture processes"
    pgrep -a 'zeek|Suricata|suricata|tcpdump' | cut -c1-78 || true
    systemd-inhibit --list --no-pager | grep a2-gateway > /dev/null &&
        echo "sleep blocked while capturing: yes"
    if [ -f /etc/dnsmasq.d/a2.conf ]; then
        echo "== devices that use this laptop (lease until, MAC, address, name)"
        while read -r end mac ip name _; do
            echo "$(date -d "@$end" +%H:%M)  $mac  $ip  $name"
        done < "$DNSM/dnsmasq.leases" 2>/dev/null || true
    fi
    echo "== disk"
    df -h "$DATA" | tail -1
    RUN=$(cat "$DNSM/run" 2>/dev/null || true)
    [ -n "$RUN" ] && du -sh "$RUN"/{zeek,suricata,pcap} 2>/dev/null || true
}

stop_capture() {
    pkill -INT -f /opt/zeek/bin/zeek || true
    pkill -INT -x Suricata-Main || pkill -INT -x suricata || true
    pkill -INT -x tcpdump || true
    pkill -f statistics/rx_bytes || true
    sleep 2
    # the ring buffer is over: home.pcap00 -> home-00.pcap, a name that
    # Windows programs recognise as a capture file
    for f in "$DATA"/capture-*/pcap/home.pcap[0-9]*; do
        [ -e "$f" ] || continue
        n=${f##*.pcap}
        mv "$f" "${f%/*}/home-$n.pcap"
    done
}

stop() {
    # end the capture; keep routing and DNS for the devices that still
    # have this laptop as gateway, but give out no more leases
    stop_capture
    if [ -n "$MIRROR" ] || [ ! -f /etc/dnsmasq.d/a2.conf ]; then
        echo "Capture stopped."
        return
    fi
    sed -i 's/^dhcp-/#dhcp-/' /etc/dnsmasq.d/a2.conf
    systemctl restart dnsmasq
    cp "$DNSM"/dnsmasq.* "$DATA"/ 2>/dev/null || true
    echo "Capture stopped. Now:"
    echo " 1. switch the DHCP server of the home router ON again"
    echo " 2. leave this laptop on for $LEASE (devices move back to the"
    echo "    router as their leases end), or reconnect each device"
    echo " 3. sudo bash $0 finish"
}

finish() {
    # nobody uses this laptop as gateway any more: give everything back
    stop_capture
    cp "$DNSM"/dnsmasq.* "$DATA"/ 2>/dev/null || true
    systemctl stop dnsmasq
    rm -f /etc/dnsmasq.d/a2.conf
    nft delete table ip a2 2>/dev/null || true
    sysctl -q -w net.ipv4.ip_forward=0
    ethtool -K "$IF" tx on > /dev/null 2>&1 || true
    con=$(cat "$DNSM/connection" 2>/dev/null || true)
    if [ -n "$con" ]; then
        nmcli con mod "$con" ipv4.method auto ipv4.addresses "" \
            ipv4.gateway "" ipv4.dns ""
        nmcli con up "$con" > /dev/null || true
    fi
    sync
    echo "Done: this laptop is a normal client of the home router again."
    echo "Your data is in $DATA"
}

case "${1:-}" in
    install) install ;;
    start) start ;;
    capture) capture ;;
    status) status ;;
    stop) stop ;;
    finish) finish ;;
    *) sed -n '2,16p' "$0"; exit 1 ;;
esac
