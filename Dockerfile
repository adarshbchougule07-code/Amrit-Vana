FROM node:22-alpine AS qr-assets
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/var/data
WORKDIR /app
COPY --from=qr-assets /app/node_modules ./node_modules
COPY . .
EXPOSE 10000
CMD ["python", "server.py"]
