FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends \
    librdkafka1 libpq5 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir confluent-kafka==2.6.0 psycopg2-binary==2.9.9
COPY main.py .
CMD ["python", "main.py"]
