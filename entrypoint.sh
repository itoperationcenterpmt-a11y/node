#!/bin/sh
# Starts as root only to hand the data folder to the unprivileged account (older installs created it as root), then drops every privilege.
# ping keeps working through its own file capability (cap_net_raw).
set -e
DATA="${DATA_DIR:-/data}"
if [ "$(id -u)" = "0" ]; then
  mkdir -p "$DATA"
  find "$DATA" ! -user node -exec chown -h node:node {} +
  exec setpriv --reuid=node --regid=node --init-groups "$@"
fi
exec "$@"
