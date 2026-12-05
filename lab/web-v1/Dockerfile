# Baseline image: built the way many tutorials do it.
FROM python:3.12-slim
WORKDIR /app
COPY web-v1/requirements.txt requirements.txt
RUN pip install -r requirements.txt
COPY app/app.py .
# Configuration file with credentials copied into the image
COPY web-v1/.env /app/.env
ENV FLASK_DEBUG=1
EXPOSE 5000
CMD ["flask", "--app", "app", "run", "--host=0.0.0.0", "--port=5000"]
