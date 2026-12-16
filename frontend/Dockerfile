# The web UI: build the SPA, then serve it from an unprivileged nginx that
# also proxies /api to the API container, so the browser sees one origin.
#
# VITE_* settings (auth mode, OIDC client) are baked in at build time; put
# them in frontend/.env.local (see docs/auth/) and rebuild with `make`.

FROM node:22-alpine AS build
WORKDIR /app

# Dependencies first, so editing src/ reuses this layer.
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

# Runs as uid 101 and listens on 8080; nothing here needs root.
FROM nginxinc/nginx-unprivileged:stable-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
