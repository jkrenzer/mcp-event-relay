FROM docker.io/library/python:3.14.11-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
RUN groupadd --gid 1000 vscode \
    && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin vscode
WORKDIR /relay
COPY relay-src ./event_relay
COPY run.py edge.py /relay/
ENV PYTHONDONTWRITEBYTECODE=1
USER root
ENTRYPOINT ["python", "/relay/run.py"]
