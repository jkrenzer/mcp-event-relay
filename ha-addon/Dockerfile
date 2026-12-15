FROM mcr.microsoft.com/devcontainers/python@sha256:9cd733cb27632a0909cfb3499ae053a346d477d4b042edb7f13f27a41f18c553
WORKDIR /relay
COPY relay-src ./event_relay
COPY run.py edge.py /relay/
ENV PYTHONDONTWRITEBYTECODE=1
USER vscode
ENTRYPOINT ["python", "/relay/run.py"]
