# Build both programs in a Go image, then copy them into a small image.
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/vbtool ./cmd/vbtool

FROM alpine:3.20
RUN adduser -D -u 10001 vault && mkdir -p /data && chown vault /data
WORKDIR /app
COPY --from=build /out/server /out/vbtool /usr/local/bin/
COPY ml/models /app/ml/models
USER vault
ENV VB_DATA_DIR=/data VB_MODEL_PATH=/app/ml/models/model-v1.json
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["server"]
