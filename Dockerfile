FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/home/sentinel SENTINEL_DB=/data/sentinel.db
RUN useradd -m -u 10001 sentinel && mkdir /data && chown sentinel /data
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && pip check
COPY . .
USER sentinel
HEALTHCHECK --start-period=45s --interval=15s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=4)"
CMD ["python","-m","uvicorn","main:app","--host","0.0.0.0","--no-proxy-headers","--no-access-log"]
