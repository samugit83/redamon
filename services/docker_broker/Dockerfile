# RedAmon Docker broker (V4)
#
# A filtering reverse proxy for the Docker Engine API. It mounts the REAL
# /var/run/docker.sock (it is a trusted component, like the orchestrator) and
# serves a RESTRICTED socket that the recon / partial-recon containers mount
# instead of the raw socket. It validates POST /containers/create so a
# compromised recon container cannot escape to the host (no -v /:/host, no
# --privileged, no non-allowlisted image). Stdlib-only — no dependencies.
FROM python:3.12-alpine@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612

WORKDIR /app
COPY broker.py .

ENV PYTHONUNBUFFERED=1

ENTRYPOINT ["python3", "broker.py"]
