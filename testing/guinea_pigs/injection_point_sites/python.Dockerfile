# One recipe for the Python services (shop, clean, front); APP names the folder to ship.
FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.1.2 psycopg2-binary==2.9.11 requests==2.32.5 \
 && useradd --system --no-create-home web
WORKDIR /app
ARG APP
COPY common/ ./
COPY ${APP}/ ./
USER web
EXPOSE 80
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
LABEL project=practice-sites
CMD ["python", "app.py"]
