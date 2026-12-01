# CPU-only Ollama assets extracted from the SHA256-pinned official archive.
# Supply scanner_runtime and ai_assets named contexts; no network/build downloads.
FROM scanner_runtime AS runtime
USER root
COPY --from=ai_assets /bin/ollama /usr/bin/ollama
COPY --from=ai_assets /lib/ollama/ /usr/lib/ollama/
COPY --from=ai_assets /cpu-assets.json /opt/onus-ai-cpu-assets.json
RUN python -c "import json,hashlib,pathlib; data=json.load(open('/opt/onus-ai-cpu-assets.json')); assert all(hashlib.sha256(pathlib.Path('/usr',name).read_bytes()).hexdigest()==digest for name,digest in data['files'].items() if name.startswith(('bin/','lib/ollama/')))" && \
    chmod a+rx /usr/bin/ollama /usr/lib/ollama/*
ENV HOME=/tmp OLLAMA_MODELS=/models OLLAMA_HOST=0.0.0.0:11434 \
    OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 \
    OLLAMA_KEEP_ALIVE=0 OLLAMA_CONTEXT_LENGTH=8192 OLLAMA_VULKAN=0 OLLAMA_NOPRUNE=1 OLLAMA_MAX_QUEUE=4 \
    LLAMA_ARG_REPACK=0 LD_LIBRARY_PATH=/usr/lib/ollama
LABEL io.onus.ai.runtime="ollama-0.40.18-cpu" \
    io.onus.ai.archive-sha256="b82649006cb5b54ed1237fa2d1a26a7f939a4fd03150033759acbff7ff315adf"
HEALTHCHECK NONE
USER 1000:1000
ENTRYPOINT ["/usr/bin/ollama"]
CMD ["serve"]
