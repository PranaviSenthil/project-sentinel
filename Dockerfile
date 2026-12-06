FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000

WORKDIR /app

RUN groupadd --system sentinel && useradd --system --gid sentinel sentinel \
    && mkdir -p /var/lib/sentinel \
    && chown -R sentinel:sentinel /app /var/lib/sentinel

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY sentinel ./sentinel
COPY aws ./aws

USER sentinel

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "sentinel.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
