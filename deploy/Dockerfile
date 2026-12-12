# NullWire $0 deployment image: client PWA + zero-disk Go relay.
# Build from repo root:  docker build -f deploy/Dockerfile -t nullwire .
# Optional build-time config (must match each other at runtime):
#   --build-arg VITE_VAPID_PUBLIC_KEY=...        (from `nullwire-relay vapid-gen`)
#   --build-arg VITE_GOOGLE_DRIVE_CLIENT_ID=...  (Google OAuth web client, drive.appdata)

FROM node:22-alpine AS client
WORKDIR /app/client
COPY client/package.json client/pnpm-lock.yaml client/pnpm-workspace.yaml ./
RUN corepack enable && pnpm install --frozen-lockfile
COPY client/ ./
ARG VITE_VAPID_PUBLIC_KEY=
ARG VITE_GOOGLE_DRIVE_CLIENT_ID=
ENV VITE_VAPID_PUBLIC_KEY=$VITE_VAPID_PUBLIC_KEY \
    VITE_GOOGLE_DRIVE_CLIENT_ID=$VITE_GOOGLE_DRIVE_CLIENT_ID
RUN pnpm build

FROM golang:1.23-alpine AS relay
WORKDIR /src/server
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /nullwire-relay ./cmd/nullwire-relay

# Scratch final image (~10 MB): no shell/OS at all. CA certificates are
# copied in explicitly (needed for outbound HTTPS to push services /
# Cloudflare TURN APIs). The relay itself writes nothing to disk; /web
# is read-only static content. Runs as nobody (numeric uid/gid).
FROM scratch
COPY --from=relay /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=relay /nullwire-relay /nullwire-relay
COPY --from=client /app/client/dist /web
EXPOSE 8080
USER 65534:65534
ENTRYPOINT ["/nullwire-relay", "serve", "--addr", "0.0.0.0:8080", "--static-dir", "/web"]
