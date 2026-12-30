#!/bin/sh
# Sends the config to vyfocus right after every commit. Without this it goes out a few seconds later.
#
# On the router: /config/scripts/commit/post-hooks.d/90-vyfocus, executable. Needs the exporter, see the README.
# VyOS runs this without root rights, as a member of the group vyattacfg, so that group has to read the settings.
/config/vyfocus/vyfocus-exporter.pyz config >/dev/null 2>&1 &
