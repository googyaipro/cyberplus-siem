# ==============================================================================
# CyberPulse SIEM: SOC Console Bot Container
# Base: Lightweight Alpine Linux with Python 3.12 (non-root)
# ==============================================================================
FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RUNNING_IN_DOCKER=true

RUN apk add --no-cache \
    postgresql-client \
    curl \
    bash \
    && adduser -D -u 1000 siem

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY scripts/ /app/scripts/
COPY sql/ /app/sql/
COPY locales/ /app/locales/
COPY reports/ /app/reports/

RUN chmod +x /app/scripts/*.sh /app/scripts/*.py \
    && chown -R siem:siem /app

USER siem

CMD ["python3", "scripts/soc_admin_bot.py"]
