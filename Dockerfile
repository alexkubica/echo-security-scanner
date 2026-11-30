FROM node:26-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build

FROM aquasec/trivy:0.76.2 AS scanner

FROM node:26-bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY --from=build /app/dist ./dist
COPY --from=scanner /usr/local/bin/trivy /usr/local/bin/trivy
COPY drizzle ./drizzle
RUN mkdir -p /home/node/.cache/trivy && chown -R node:node /home/node/.cache
USER node
ENV HOST=0.0.0.0 PORT=3000 TRIVY_CACHE_DIR=/home/node/.cache/trivy
EXPOSE 3000
CMD ["node", "dist/api/main.js"]
