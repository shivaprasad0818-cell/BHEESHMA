FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
# nmap: network scans (TCP connect only, no raw sockets needed). libpq not needed: psycopg[binary].
RUN apt-get update && apt-get install -y --no-install-recommends nmap tini && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 bheeshma
WORKDIR /app
COPY requirements.txt requirements-worker.txt ./
RUN pip install -r requirements-worker.txt
COPY . .
RUN chmod +x docker-entrypoint.sh && mkdir -p /data/evidence /data/reports /data/uploads /data/audit && chown -R bheeshma /data /app
USER bheeshma
ENV EVIDENCE_DIR=/data/evidence REPORT_DIR=/data/reports UPLOAD_DIR=/data/uploads AUDIT_ANCHOR_FILE=/data/audit/audit-anchors.jsonl
EXPOSE 8000
ENTRYPOINT ["/usr/bin/tini", "--", "./docker-entrypoint.sh"]
CMD ["api"]
