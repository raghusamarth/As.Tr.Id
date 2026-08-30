# Container for the detection backend AND the static frontend it serves
# (backend/main.py mounts frontend/ at "/"). Ollama is NOT containerized
# here - see README "Running with Docker" for why, and how to run it
# alongside this container.
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY config.py .
COPY ml/ ml/
COPY backend/ backend/
COPY frontend/ frontend/

# results/ (metrics.json etc.) is committed evidence, not a build output -
# copying it in lets /api/v1/model/metrics serve real numbers even before
# anyone retrains inside the container.
COPY results/ results/

# The trained model artifact is NOT baked into the image (it's a build
# artifact of ml/training/train.py, not source code) - mount it at runtime.
ENV MODEL_PATH=/app/models/network_ids_model.pkl
VOLUME ["/app/models"]

# $PORT is read for compatibility with PaaS hosts (Render, Railway, etc.)
# that assign the listen port at runtime; defaults to 8000 for local/compose use.
ENV PORT=8000
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://localhost:{os.environ.get(\"PORT\",8000)}/health', timeout=3)" || exit 1

CMD ["sh", "-c", "uvicorn backend.main:app --host 0.0.0.0 --port ${PORT}"]
