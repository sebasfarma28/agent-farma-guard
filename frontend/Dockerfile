# ============================================================
# Stage 1: Build — Node.js 20 Alpine
# ============================================================
FROM node:20-alpine AS builder

WORKDIR /app

# Instalar dependencias primero (aprovechar cache de capas)
COPY package*.json ./
RUN npm ci --only=production=false

# Copiar el codigo fuente y compilar
COPY . .
RUN npm run build

# ============================================================
# Stage 2: Runtime — Nginx 1.25 Alpine
# ============================================================
FROM nginx:1.25-alpine AS runtime

# Copiar el build estatico al directorio de nginx
COPY --from=builder /app/dist /usr/share/nginx/html

# Copiar configuracion nginx para SPA
COPY nginx-spa.conf /etc/nginx/conf.d/default.conf

# Puerto expuesto (no standard 80 para evitar privilegios)
EXPOSE 3000

# Usuario no-root
RUN addgroup -g 1001 appgroup && \
    adduser -u 1001 -G appgroup -s /bin/sh -D appuser && \
    chown -R appuser:appgroup /usr/share/nginx/html && \
    chown -R appuser:appgroup /var/cache/nginx && \
    chown -R appuser:appgroup /var/log/nginx && \
    touch /var/run/nginx.pid && \
    chown appuser:appgroup /var/run/nginx.pid

USER appuser

CMD ["nginx", "-g", "daemon off;"]
