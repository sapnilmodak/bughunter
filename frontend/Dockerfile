FROM node:22-alpine AS deps

WORKDIR /app
COPY package*.json ./
RUN npm ci

FROM node:22-alpine AS builder

WORKDIR /app

ARG NEXT_PUBLIC_API_URL=http://localhost:8000
ARG NEXT_PUBLIC_WS_URL=ws://localhost:8000
ARG API_INTERNAL_URL=http://api:8000
ARG NEXT_PUBLIC_API_DIRECT=false

ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
ENV NEXT_PUBLIC_WS_URL=$NEXT_PUBLIC_WS_URL
ENV API_INTERNAL_URL=$API_INTERNAL_URL
ENV NEXT_PUBLIC_API_DIRECT=$NEXT_PUBLIC_API_DIRECT
ENV NODE_ENV=production

COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

FROM node:22-alpine AS runner

WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000
ENV HOSTNAME=0.0.0.0

COPY --from=builder /app/public ./public
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
# Preload that disables Node's default request/header timeouts so large,
# slow uploads proxied through the /api rewrite aren't cut off (see the file).
COPY --from=builder /app/server-timeouts.js ./server-timeouts.js

# Standalone output excludes .next/cache (ISR cache is created at runtime); without this,
# the non-root `node` user below can't create it and every render logs an EACCES warning.
RUN mkdir -p .next/cache && chown -R node:node .next

# Standalone output only needs read access; run as the image's built-in non-root user.
USER node

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=5 \
  CMD wget -qO- http://127.0.0.1:3000 >/dev/null 2>&1 || exit 1

CMD ["node", "--require", "./server-timeouts.js", "server.js"]
