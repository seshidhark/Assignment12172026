FROM python:3.15-slim AS testbase
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Install available distribution fixes before adding application dependencies.
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
RUN python -m pip install --no-cache-dir --upgrade pip setuptools "wheel>=0.46.2" "jaraco.context>=6.1.0"
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m appuser && mkdir -p logs app/upload_files app/download_tickets && chown -R appuser /srv
USER appuser
ENV PATH="/home/appuser/.local/bin:${PATH}"
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=2).status == 200 else 1)"
CMD ["gunicorn", "-b", "0.0.0.0:5000", "-w", "2", "run:app"]

# Only the test target installs extra packages at run time.
FROM testbase AS runtime
USER root
RUN python -m pip uninstall -y pip
USER appuser
