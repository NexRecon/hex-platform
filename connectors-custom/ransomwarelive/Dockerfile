# Derived ransomware.live connector with tolerant date parsing.
#
# Pinned to 6.2.18 because pycti talks to the platform's GraphQL API and every
# connector at that tag pins pycti==6.2.18. Bumping only this connector to get
# an upstream date fix would also bump its pycti, which is the mismatch that
# breaks. Patching the one function keeps the pin and fixes the bug.
#
# Build context is the REPO ROOT, like opencti-custom:
#   docker compose -f docker-compose.yml -f compose/docker-compose.ti.yml \
#     -f compose/docker-compose.connectors.yml build connector-ransomwarelive
FROM opencti/connector-ransomwarelive:6.2.18

COPY connectors-custom/ransomwarelive/patch_dates.py /tmp/osint-patch-dates.py

# The patch refuses to guess: if upstream moved any of the three call sites,
# this RUN fails and the image is never produced. A build that succeeds is a
# build whose connector provably parses both date formats - patch_dates.py
# runs its own self-test before writing.
RUN python3 /tmp/osint-patch-dates.py /opt/connector/lib/ransomConn.py \
 && rm -f /tmp/osint-patch-dates.py
