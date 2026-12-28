FROM node:24-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web ./
RUN npm run build

FROM python:3.13-slim-trixie AS docs
RUN pip install --no-cache-dir mkdocs==1.6.1 mkdocs-material==9.8.3
WORKDIR /docs
COPY mkdocs.yml ./
COPY docs ./docs
RUN mkdocs build --quiet --site-dir /site

FROM python:3.13-slim-trixie
WORKDIR /srv
COPY server/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY server/schema.sql ./
COPY server/app ./app
COPY --from=web /web/out /web
COPY --from=docs /site /web/docs
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001
CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8090", "--no-server-header"]
