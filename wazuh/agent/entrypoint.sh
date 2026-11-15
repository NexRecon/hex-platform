#!/bin/sh
# Start the Wazuh agent and keep the container attached to its log.
#
# The enrollment key is kept in a volume (/var/ossec/keys) so that recreating
# the container keeps the same agent: the manager refuses a second enrollment
# under the same name for an hour after the first one disconnects. Enrollment
# renames a new client.keys into place, which would replace a symlink, so the
# key is copied in before start and copied back out once it exists.
set -e
KEEP=/var/ossec/keys/client.keys
KEYS=/var/ossec/etc/client.keys

mkdir -p /var/ossec/keys
if [ -s "$KEEP" ]; then
  cp "$KEEP" "$KEYS"
  chown root:wazuh "$KEYS"
  chmod 640 "$KEYS"
fi

/var/ossec/bin/wazuh-control start

# after a first enrollment, keep the new key
(
  for _ in $(seq 1 120); do
    if [ -s "$KEYS" ]; then
      cmp -s "$KEYS" "$KEEP" || cp "$KEYS" "$KEEP"
      exit 0
    fi
    sleep 5
  done
) &

trap '/var/ossec/bin/wazuh-control stop; exit 0' TERM INT
tail -F /var/ossec/logs/ossec.log &
wait $!
