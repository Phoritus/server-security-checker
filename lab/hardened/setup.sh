#!/bin/sh
# The same configuration file as the vulnerable lab, with safe permissions.
set -eu

echo "debug=false" > /etc/lab-app.conf
chmod 0644 /etc/lab-app.conf
