# Microsoft dev-3.14-bookworm index, registry existence verified 2026-12-12.
# Development image pinned immutably; runtime assertions are required below.
FROM mcr.microsoft.com/devcontainers/python@sha256:9cd733cb27632a0909cfb3499ae053a346d477d4b042edb7f13f27a41f18c553 AS development
USER root
RUN python -c "import sys; assert sys.version_info[:2] == (3, 14), sys.version"
RUN python -m venv /opt/relay-poetry \
    && /opt/relay-poetry/bin/python -m pip install --no-cache-dir --index-url https://pypi.org/simple poetry==2.3.0 \
    && /opt/relay-poetry/bin/poetry --version
ENV PATH="/opt/relay-poetry/bin:${PATH}"
USER vscode

FROM development AS verification
USER root
WORKDIR /relay
COPY --chown=vscode:vscode . /relay
USER vscode
# Do not inherit the Windows fallback venv. Build context excludes it.
RUN poetry env use /usr/local/bin/python \
    && poetry install --no-interaction \
    && poetry run python verify_environment.py \
    && poetry run python check.py
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["/relay/.venv/bin/python", "check.py"]
