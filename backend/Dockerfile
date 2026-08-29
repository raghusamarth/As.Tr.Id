# Minimal container for the detection backend only (Phase 2 scope).
# Streamlit UI and Ollama are NOT containerized here - see README "Running
# with Docker" for why, and how to run them alongside this container.
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY config.py .
COPY ml/ ml/
COPY backend/ backend/

# The trained model artifact is NOT baked into the image (it's a build
# artifact of ml/training/train.py, not source code) - mount it at runtime.
ENV MODEL_PATH=/app/models/network_ids_model.pkl
VOLUME ["/app/models"]

EXPOSE 8000

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
