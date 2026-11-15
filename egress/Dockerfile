# Egress proxy: the lab's only route to the internet, and only to the hosts in
# egress/allowed-hosts.txt. Started only with the `egress` compose profile.
# Same pinned base as the tor image; the CI `images` job says when to move it.
FROM alpine:3.24@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
RUN apk add --no-cache squid
COPY egress/squid.conf /etc/squid/squid.conf
# the default list; compose mounts egress/allowed-hosts.txt over it
COPY egress/allowed-hosts.txt /etc/squid/allowed-hosts.txt
USER squid
EXPOSE 3128
CMD ["squid", "-N", "-f", "/etc/squid/squid.conf"]
