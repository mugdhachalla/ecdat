# ECDAT backend (FastAPI). Built to run standalone, but docker-compose.yml
# bind-mounts the real repository over /app so the API can scan real
# repository_path values (demo_scenarios/, demo_repository/, etc.) and
# persist data/ecdat.db and .ecdat/ snapshots back to the host -- the same
# local-first behavior the tool has outside Docker.
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY analysis/ ./analysis/

EXPOSE 8000

CMD ["uvicorn", "analysis.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
