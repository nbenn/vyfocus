FROM node:24-alpine AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY vyfocus/ vyfocus/
COPY --from=frontend /src/vyfocus/web/ vyfocus/web/
RUN pip install --no-cache-dir --root-user-action=ignore '.[web]' && rm -rf /src/* \
    && mkdir /data && chown 1000:1000 /data
WORKDIR /
USER 1000:1000
ENV VYFOCUS_DATA=/data PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8080
CMD ["vyfocus", "serve", "--host", "0.0.0.0", "--port", "8080"]
