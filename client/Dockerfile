# Stage 1: Build aplikasi frontend Vite + TypeScript menggunakan Node.js 22
# (sesuai versi Node.js di .github/workflows/ci.yml)
FROM node:22-alpine AS builder

WORKDIR /app

# Salin manifest dependensi lebih dulu agar layer `npm ci` bisa di-cache
# selama package.json dan package-lock.json tidak berubah.
COPY package.json package-lock.json ./
RUN npm ci

# Salin sisa source code (sudah disaring oleh client/.dockerignore).
COPY . .

# Jalankan typecheck (tsc --noEmit) dan build produksi (vite build) ke /app/dist.
RUN npm run build

# Stage 2: Runtime ringan berbasis Nginx untuk menyajikan file statis hasil build.
# Node.js, npm, TypeScript, dan devDependencies tidak ikut ke image akhir.
FROM nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce AS runtime

# Batasi hak tulis Nginx ke direktori kerja, bukan aset atau konfigurasi.
RUN apk add --no-cache --upgrade \
    'busybox>=1.37.0-r35' 'busybox-binsh>=1.37.0-r35' 'ssl_client>=1.37.0-r35' 'zlib>=1.4-r0' \
    && command -v wget \
    && rm -rf /usr/share/nginx/html/* \
    && mkdir -p /run/nginx /var/cache/nginx \
    && chown nginx:nginx /run/nginx /var/cache/nginx \
    && chmod 700 /run/nginx /var/cache/nginx \
    && sed -i -e '/^user /d' -e 's|/run/nginx.pid|/run/nginx/nginx.pid|' /etc/nginx/nginx.conf

# Salin hasil build produksi dari stage builder ke document root Nginx.
COPY --from=builder /app/dist /usr/share/nginx/html

# Salin konfigurasi virtual host & reverse proxy BeamP2P.
COPY nginx.conf /etc/nginx/conf.d/default.conf

USER nginx
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/index.html"]

# Jalankan Nginx di foreground agar Docker dapat memantau proses utama container.
CMD ["nginx", "-g", "daemon off;"]
