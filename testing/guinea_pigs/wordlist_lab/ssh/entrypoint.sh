#!/bin/sh
# Creates the planted users from /lab/users.txt (user:password, split on the first colon, so a
# password may hold spaces), then runs sshd in the foreground, logging to stderr (docker logs).
set -eu
while IFS= read -r line; do
  [ -n "$line" ] || continue
  user=${line%%:*}
  id "$user" >/dev/null 2>&1 || adduser -D -s /bin/sh "$user"
  printf '%s\n' "$line" | chpasswd
done < /lab/users.txt
exec /usr/sbin/sshd -D -e
