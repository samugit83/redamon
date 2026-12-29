FROM python:3.12-slim
RUN pip install -q --no-cache-dir --root-user-action=ignore flask==3.1.0 waitress==3.0.2 \
    psycopg2-binary==2.9.10 pymysql==1.1.1 ldap3==2.9.1 lxml==5.3.0 pyyaml==6.0.2 cryptography==44.0.0
WORKDIR /srv
COPY *.py /srv/
EXPOSE 80
CMD ["python3", "-u", "/srv/server.py"]
