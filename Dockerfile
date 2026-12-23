# Étape 1 
FROM python:3.13.18-alpine3.25 AS builder
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /venv \
 && /venv/bin/pip install --no-cache-dir -r requirements.txt \
 && /venv/bin/pip uninstall -y pip

# Étape 2 : image d'exécution
FROM python:3.13.18-alpine3.25

RUN apk upgrade --no-cache \
 && python -m pip uninstall -y pip \
 && addgroup -S -g 10001 app \
 && adduser -S -u 10001 -G app app
WORKDIR /srv
COPY --from=builder /venv /venv
COPY app ./app
ENV PATH="/venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
