FROM python:3.12-slim
WORKDIR /srv
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -r app && mkdir -p /srv/data && chown -R app /srv
USER app
EXPOSE 5000
HEALTHCHECK --interval=3s --timeout=3s --retries=20 CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5000/healthz',timeout=2)"
CMD ["gunicorn", "--preload", "-b", "0.0.0.0:5000", "-w", "2", "app:app"]
