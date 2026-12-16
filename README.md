# runway-exit-check

Node.js VLESS over WebSocket server (TCP and UDP, including WS early data) with egress checks. No runtime dependencies.

## Environment variables

Set these in the deployment platform; never commit real values:

- `UUID` - VLESS user UUID.
- `WS_PATH` - secret WebSocket path, for example `/replace-with-a-random-path`.
- `PORT` - listen port (default `8080`).

If `UUID` or `WS_PATH` is missing/invalid, VLESS is disabled but the HTTP checks still run.

## HTTP endpoints

- `GET /` (and `/healthz`) returns `ok`.
- `GET /exit` reports the outbound IP from multiple sources as JSON.

## Routing rules

Destinations under `.cn` (including the Chinese IDN TLDs) are blocked, as are localhost and private/reserved literal IP destinations.

## Docker

GitHub Actions builds and pushes `ghcr.io/gooliwood/runway-exit-check:latest` on pushes to `main`. The image runs as `USER 1000`.
