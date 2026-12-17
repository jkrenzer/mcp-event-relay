FROM docker.io/library/python:3.14.11-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
RUN groupadd --gid 1000 vscode \
    && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin vscode
ARG TARGETARCH
COPY dependencies /tmp/relay-dependencies
RUN python /tmp/relay-dependencies/install-authplane.py "$TARGETARCH" \
    && python -m pip --isolated --disable-pip-version-check --no-cache-dir install \
        --index-url https://pypi.org/simple --only-binary=:all: --require-hashes --target /opt/jose \
        -r "/tmp/relay-dependencies/$TARGETARCH.lock" -r /tmp/relay-dependencies/websockets.lock
RUN python /tmp/relay-dependencies/install-tunnel.py "$TARGETARCH"
WORKDIR /relay
COPY relay-src ./event_relay
COPY run.py edge.py authplane_users.py authplane_clients.py /relay/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/opt/jose
USER root
ENTRYPOINT ["python", "/relay/run.py"]
