# ==========================================
# Stage 1: Build Frontend Assets
# ==========================================
FROM node:22-alpine AS frontend-builder
WORKDIR /build

COPY frontend/package*.json ./
RUN npm install

COPY frontend/ ./
ENV BUILD_DIR=/build/dist
RUN npm run build

# ==========================================
# Stage 2: Python Runtime & Application
# ==========================================
FROM python:3.13-slim AS runtime

# Install system dependencies (iptables for active mitigation, curl for healthcheck)
RUN apt-get update && apt-get install -y --no-install-recommends \
    iptables \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python backend dependencies
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend code
COPY backend/app /app/app

# Copy compiled frontend from builder stage into /app/static
COPY --from=frontend-builder /build/dist /app/static

# Default environment configuration
ENV PORT=9000 \
    HOST=0.0.0.0 \
    PYTHONUNBUFFERED=1 \
    SENTINEL_DATA_DIR=/app/data \
    AUTH_LOG_PATH=/host/auth.log

EXPOSE 9000

# Run FastAPI backend with Uvicorn on Port 9000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "9000"]
