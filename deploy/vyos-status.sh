#!/bin/sh
# Sends what the router is doing (rule counters, leases, VPNs, VRRP, disk)
# and what has happened (blocked packets, logins, connections) to vyfocus. Not tested on a real VyOS yet.
#
# On the router, next to the files of vyos-post-commit.sh:
#   /config/scripts/vyfocus-status   this file, executable
#   set system task-scheduler task vyfocus executable path /config/scripts/vyfocus-status
#   set system task-scheduler task vyfocus interval 5m
URL=https://vyfocus.home.example/api/status/$(hostname)

{
    status=$(python3 /config/vyfocus/vyfocus.pyz status) &&
    printf '%s\n' "$status" |
        curl -sS --fail --max-time 20 -o /dev/null -H @/config/vyfocus/header --data-binary @- "$URL"
} 2>&1 | logger -t vyfocus
