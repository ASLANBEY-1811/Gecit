# Geçit sunucusu / server
#   docker compose up -d && docker compose logs gecit   (ilk cihazın QR kodu günlükte / first device QR in the log)
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/gecit .

FROM alpine:3.21
RUN apk add --no-cache iptables ca-certificates
COPY --from=build /out/gecit /usr/local/bin/gecit
COPY packaging/docker/entrypoint.sh /entrypoint.sh
VOLUME /etc/gecit
EXPOSE 443/tcp 443/udp
ENTRYPOINT ["/entrypoint.sh"]
