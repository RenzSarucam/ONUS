# Supply a reviewed immutable ZAP image with its packaged baseline script.
ARG ONUS_ZAP_IMAGE
FROM ${ONUS_ZAP_IMAGE}
COPY backend/tool_runtime /app/backend/tool_runtime
USER 1000:1000
ENV HOME=/tmp PYTHONPATH=/app/backend
WORKDIR /tmp
HEALTHCHECK NONE
ENTRYPOINT ["python", "-m", "tool_runtime.runner"]
