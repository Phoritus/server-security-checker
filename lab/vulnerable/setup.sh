#!/bin/sh
# Plants deliberate problems, for the lab only.
set -eu

# LNX-004: a second account with UID 0. It has no password and no shell.
useradd --non-unique --uid 0 --gid 0 --no-create-home --shell /usr/sbin/nologin backdoor
# LNX-005: every user can read the password file.
chmod 0644 /etc/shadow
# LNX-006: every user can change a configuration file.
echo "debug=true" > /etc/lab-app.conf
chmod 0666 /etc/lab-app.conf
# LNX-008: an account that opens without a password.
useradd --no-create-home --shell /usr/sbin/nologin guest
passwd --delete guest
