# Supply a reviewed immutable ZAP image with its packaged baseline script.
ARG ONUS_ZAP_IMAGE
ARG ONUS_APP_IMAGE
FROM scratch AS dependency_archives
FROM ${ONUS_APP_IMAGE} AS client
USER root
COPY backend/tool_runtime/requirements-zap.lock /tmp/requirements-zap.lock
RUN --mount=type=bind,from=dependency_archives,target=/archives \
    pip install --no-cache-dir --no-index --only-binary=:all: --require-hashes --find-links=/archives \
      --target /opt/onus-zap-deps -r /tmp/requirements-zap.lock
FROM ${ONUS_ZAP_IMAGE}
COPY --from=client /opt/onus-zap-deps /opt/onus-zap-deps
COPY backend/tool_runtime /app/backend/tool_runtime
USER root
RUN python /app/backend/tool_runtime/select_zap_addons.py
USER 1000:1000
ENV HOME=/tmp PYTHONPATH=/app/backend:/opt/onus-zap-deps
RUN python -c "from zapv2 import ZAPv2; import requests, yaml; assert callable(requests.Session) and callable(yaml.safe_load)"
WORKDIR /tmp
HEALTHCHECK NONE
ENTRYPOINT ["python", "-m", "tool_runtime.runner"]
