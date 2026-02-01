# Stage 1: Build dependencies
FROM node:22-alpine3.21 AS builder
WORKDIR /app
COPY package.json package-lock.json ./
ENV NODE_ENV=production
RUN npm ci --omit=dev && npm cache clean --force

# Stage 2: Minimal production runtime
FROM node:22-alpine3.21

# tini for signal handling (~30KB)
RUN apk add --no-cache tini

LABEL org.opencontainers.image.title="Zoom Demo App"

ENV NODE_ENV=production
USER node
WORKDIR /app

COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --chown=node:node package.json index.js ./

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD node -e "require('http').get('http://localhost:8080/',(r)=>process.exit(r.statusCode===200?0:1))"

ENTRYPOINT ["/sbin/tini","--"]
CMD ["node","index.js"]
