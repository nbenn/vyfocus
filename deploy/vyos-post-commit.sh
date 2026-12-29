#!/bin/sh
# Sends the config to vyfocus after every commit. Not tested on a real VyOS yet.
#
# On the router:
#   /config/scripts/commit/post-hooks.d/90-vyfocus   this file, executable
#   /config/vyfocus/vyfocus.pyz                      from the releases
#   /config/vyfocus/header                           one line: Authorization: Bearer <token>
#
# VyOS runs this without root rights, as a member of the group vyattacfg. So that it can read the token:
#   sudo chown root:vyattacfg /config/vyfocus/header && sudo chmod 640 /config/vyfocus/header
#
# vyfocus shows the router under its host name.
# `strip` removes the secrets before anything leaves the router.
URL=https://vyfocus.home.example/api/config/$(hostname)

(
    config=$(/opt/vyatta/bin/vyatta-op-cmd-wrapper show configuration json |
        python3 /config/vyfocus/vyfocus.pyz strip /dev/stdin) &&
    printf '%s\n' "$config" |
        curl -sS --fail --max-time 20 -H @/config/vyfocus/header --data-binary @- "$URL"
) 2>&1 | logger -t vyfocus &
