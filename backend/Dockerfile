FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install deps first for layer caching (README must exist for the hatchling build).
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --upgrade pip && pip install -e .

COPY data ./data

EXPOSE 8000
CMD ["uvicorn", "soc.app:app", "--host", "0.0.0.0", "--port", "8000"]
