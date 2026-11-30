FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 THREATCRAFT_HOST=0.0.0.0
RUN apt-get update && apt-get install -y --no-install-recommends graphviz fonts-dejavu-core fonts-liberation fonts-noto-cjk libcairo2 libpango-1.0-0 libpangoft2-1.0-0 libgdk-pixbuf-2.0-0 shared-mime-info ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements-docker.txt ./
RUN pip install --no-cache-dir -r requirements-docker.txt
COPY . .
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/',timeout=3).close()"
CMD ["python", "run_web.py", "--no-browser"]
