# Wazuh agent for the lab: Docker events (through the read-only proxy in
# wazuh/docker-events/) and integrity monitoring of the lab's configuration.
# Built here: Wazuh published no agent image at 4.9.0, and this one also carries
# the DockerListener patch, this lab's ossec.conf and its entrypoint. Since 4.14
# there is an official wazuh/wazuh-agent image; moving onto it would still need
# all three, so it stays a rebuild until someone compares the two.
# Build context is the repository root (see wazuh/single-node/docker-compose.yml).
# Pinned by digest, so a rebuild is the same image; the CI `images` job says when to move it.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ARG WAZUH_VERSION=4.14.8-1
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gnupg procps \
       python3 python3-docker \
    && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
       | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
       > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends "wazuh-agent=${WAZUH_VERSION}" \
    && apt-get purge -y curl gnupg && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*
# Wazuh's docker-listener parses each read as one event and dies on a burst;
# see the script for what it changes and why
COPY wazuh/agent/patch_docker_listener.py /tmp/patch_docker_listener.py
RUN python3 /tmp/patch_docker_listener.py /var/ossec/wodles/docker/DockerListener \
    && rm /tmp/patch_docker_listener.py
COPY wazuh/agent/ossec.conf /var/ossec/etc/ossec.conf
COPY wazuh/agent/entrypoint.sh /entrypoint.sh
RUN chown root:wazuh /var/ossec/etc/ossec.conf && chmod 640 /var/ossec/etc/ossec.conf \
    && chmod 755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
