# ==============================================================================
# SecureAuth Multi-Stage Dockerfile
# Builds React frontend + compiles C11 backend (Mongoose + SQLite3 + libsodium)
# Runs both from ONE single container on $PORT (default 8080).
# ==============================================================================

# Stage 1: Build React + Vite frontend
FROM node:20-alpine AS frontend-build
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: Compile C backend
FROM debian:bookworm-slim AS backend-build
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libc6-dev make libsodium-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app/backend
COPY backend/ ./
RUN gcc -Wall -Wextra -std=gnu11 -O2 \
    -Iinclude -Ithird_party/mongoose -Ithird_party/cjson -Ithird_party/sqlite \
    -DMG_ENABLE_LINES=0 -DSQLITE_THREADSAFE=1 \
    src/main.c src/server.c src/registration.c src/authentication.c \
    src/security.c src/reports.c src/database.c src/api.c \
    third_party/mongoose/mongoose.c third_party/cjson/cJSON.c third_party/sqlite/sqlite3.c \
    -o secureauth_server -lsodium -lpthread -ldl -lm

# Stage 3: Minimal runtime image
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    libsodium23 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app/backend
COPY --from=backend-build /app/backend/secureauth_server ./secureauth_server
COPY --from=frontend-build /app/frontend/dist /app/frontend/dist
RUN mkdir -p data logs

ENV PORT=8080
ENV SECUREAUTH_STATIC_DIR=/app/frontend/dist
EXPOSE 8080

CMD ["./secureauth_server"]
