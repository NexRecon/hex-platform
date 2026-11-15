# Egress proxy: the lab's only route to the internet, and only to the hosts in
# egress/allowed-hosts.txt. Started only with the `egress` compose profile.
# Same pinned base as the tor image; the CI `images` job says when to move it.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache squid
COPY egress/squid.conf /etc/squid/squid.conf
# the default list; compose mounts egress/allowed-hosts.txt over it
COPY egress/allowed-hosts.txt /etc/squid/allowed-hosts.txt
USER squid
EXPOSE 3128
CMD ["squid", "-N", "-f", "/etc/squid/squid.conf"]
