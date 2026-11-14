# bpcd, the central compliance server, as one image. Build from the repository root:
#   docker build -f deploy/Dockerfile -t bulletproof-compliance:0.1.0.dev10 .
# deploy/constraints.txt pins every dependency. Regenerate it after changing pyproject.toml with the
# command in docs/deploy.md, then rebuild.

FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
# pip is removed after the install: bpcd never needs it at run time.
# WeasyPrint renders the PDFs through Pango; DejaVu is the fallback face for the document fonts.
# The base image is pinned by digest, so upgrade the OS packages at build to pick up Debian security fixes.
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
COPY deploy/constraints.txt /tmp/constraints.txt
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check \
        -c /tmp/constraints.txt "$(ls /wheels/bulletproof_compliance-*.whl)[server]" \
 && rm -r /wheels /tmp/constraints.txt \
 && pip uninstall -y -q --root-user-action=ignore pip \
 && useradd --system --uid 10001 --home-dir /data --no-create-home bpcd \
 && mkdir /data && chown bpcd /data && chmod 700 /data
USER bpcd
ENV BPCD_DATA_DIR=/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8740
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD ["python", "-c", "import os, sys, urllib.request; port = os.environ.get('BPCD_PORT') or '8740'; sys.exit(urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=4).status != 200)"]
ENTRYPOINT ["bpcd"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8740"]
