# Multi-stage: build the Vite app, serve the static output via nginx --
# same "small final image, no Node toolchain at runtime" pattern as
# runtime_lab's services.
FROM node:20-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:alpine
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
