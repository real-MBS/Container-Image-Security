# Hardened image: current dependencies, no secrets in layers, non-root user.
FROM python:3.12-slim
RUN useradd --system --uid 10001 --no-create-home appuser
WORKDIR /app
COPY web-v2/requirements.txt requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY app/app.py .
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "app:app"]
