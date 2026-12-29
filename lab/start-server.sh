#!/bin/sh
# Start the lab server: a small web service, and SSH with fresh host keys.
set -eu

ssh-keygen -A
mkdir -p /srv/www
python3 -m http.server 8080 --bind "$WEB_ADDRESS" --directory /srv/www &
# LNX-009: a harmless stand-in for the Docker daemon. It has the name, the options and an open
# port, but it answers nothing. lab/real-linux.sh tests real Docker daemons.
bash -c 'exec -a dockerd /usr/bin/python3 -c "
import socket, sys, time
server = socket.create_server((sys.argv[-1], 2375))
time.sleep(1e9)
" -H "tcp://$WEB_ADDRESS:2375" "$WEB_ADDRESS"' &
exec /usr/sbin/sshd -D -e
