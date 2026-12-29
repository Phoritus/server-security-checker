#!/bin/sh
# Start the lab server: a small web service, and SSH with fresh host keys.
set -eu

ssh-keygen -A
mkdir -p /srv/www
python3 -m http.server 8080 --bind "$WEB_ADDRESS" --directory /srv/www &
exec /usr/sbin/sshd -D -e
