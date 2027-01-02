# Runs the benchmark servers and the module's core against them.
FROM python:3.12-slim
RUN pip install -q --no-cache-dir --root-user-action=ignore Flask==3.1.0 ldap3==2.9.1 \
    lxml==6.0.0 elementpath==5.0.3 SQLAlchemy==2.0.40 PyYAML==6.0.2 requests==2.32.4 \
    jproperties==2.1.2 passlib==1.7.4 pycryptodomex==3.23.0 cryptography==44.0.3 \
    beautifulsoup4==4.12.3 waitress==3.0.2 python-Levenshtein==0.27.1
