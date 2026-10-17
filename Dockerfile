FROM python:3.12-slim
LABEL maintainer="npm-sync"

# Ensure Python output is sent directly to terminal/logs without buffering
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py api.py sync.py utils.py config.example.yml run_tests.py ./
COPY tests/ ./tests/

# If you mount a config.yml at runtime, it will be used instead of the example.
CMD ["python", "-u", "main.py"]
