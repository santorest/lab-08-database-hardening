# PostgreSQL 18.6 with pgAudit from the PostgreSQL Global Development Group repository (already configured in the image).
FROM postgres:18.7-trixie@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328
RUN apt-get update \
 && apt-get install -y --no-install-recommends postgresql-18-pgaudit=18.0-3.pgdg13+1 \
 && rm -rf /var/lib/apt/lists/*
