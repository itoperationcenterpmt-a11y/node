# Guacamole browser client (RDP/VNC), fetched once at build time so the app needs no internet at run time
FROM node:22-alpine AS guac
RUN mkdir /g && cd /g && npm install --no-audit --no-fund guacamole-common-js@1.5.0 leaflet@1.9.4

FROM python:3.12-slim

# net-snmp CLI for SNMP, ping and traceroute for the Remote tools
RUN apt-get update \
 && apt-get install -y --no-install-recommends snmp iputils-ping traceroute ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY --from=guac /g/node_modules/guacamole-common-js/dist/esm/guacamole-common.min.js ./app/static/vendor/guacamole-common.js
COPY --from=guac /g/node_modules/leaflet/dist/leaflet.js ./app/static/vendor/leaflet.js
COPY --from=guac /g/node_modules/leaflet/dist/leaflet.css ./app/static/vendor/leaflet.css

ENV PORT=8989 DATA_DIR=/data PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8989
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s \
  CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8989')+'/api/health',timeout=4)"

RUN useradd --system --create-home --uid 10001 node
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh
# The process itself runs as the unprivileged user `node`. See docs/KEAMANAN.md.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips=${FORWARDED_ALLOW_IPS:-127.0.0.1}"]
