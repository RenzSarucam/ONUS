# Build only after the runtime app image and source snapshot have been verified.
ARG ONUS_APP_IMAGE
FROM scratch AS scanner_archives
FROM ${ONUS_APP_IMAGE}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends perl && rm -rf /var/lib/apt/lists/*
COPY --from=scanner_archives / /opt/onus/
COPY backend/tool_runtime /app/backend/tool_runtime
COPY backend/tool_runtime/csp.yaml /opt/onus/csp.yaml
COPY backend/tool_runtime/paths.txt /opt/onus/paths.txt
RUN chmod 0755 /opt/onus/bin/nuclei /opt/onus/bin/ffuf /opt/onus/bin/katana && \
    test -x /opt/onus/bin/nuclei && test -x /opt/onus/bin/ffuf && test -x /opt/onus/bin/katana && \
    test -f /opt/onus/nikto/program/nikto.pl
USER 1000:1000
ENV HOME=/tmp PYTHONPATH=/app/backend
WORKDIR /tmp
HEALTHCHECK NONE
ENTRYPOINT ["python", "-m", "tool_runtime.runner"]
