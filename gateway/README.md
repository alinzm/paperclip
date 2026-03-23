# Paperclip Auth Gateway

A standalone reverse proxy that adds proper cookie-based authentication in front of Paperclip. Replaces Caddy basic auth with persistent sessions that work reliably on mobile.

## Why

- Caddy basic auth doesn't persist sessions well, especially on mobile browsers
- This gateway uses **30-day sliding sessions** with httpOnly cookies
- Completely independent from Paperclip's built-in auth — no upstream merge conflicts
- First user to visit the login page can create an account; after that, new users must be added via CLI

## Quick Start

```bash
# Start everything (from repo root)
docker compose -f docker-compose.yml -f docker-compose.gateway.yml up -d

# Visit http://<your-host>:3200/gateway/login
# Create your account (first user only)
```

## Managing Users

```bash
# Add a user
docker compose -f docker-compose.yml -f docker-compose.gateway.yml \
  exec gateway node manage-users.mjs add user@example.com "User Name"

# List users
docker compose -f docker-compose.yml -f docker-compose.gateway.yml \
  exec gateway node manage-users.mjs list

# Remove a user
docker compose -f docker-compose.yml -f docker-compose.gateway.yml \
  exec gateway node manage-users.mjs remove user@example.com
```

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `GATEWAY_PORT` | `3200` | Port the gateway listens on |
| `GATEWAY_SESSION_DAYS` | `30` | Session lifetime in days (sliding) |
| `GATEWAY_COOKIE_SECURE` | `false` | Set to `true` if behind HTTPS termination |

## Architecture

```
Browser → Gateway (:3200) → Paperclip Server (:3100)
              ↓
         SQLite DB (users + sessions)
```

- Gateway handles auth with its own user/session database
- All requests require a valid session cookie
- Sessions auto-refresh on every request (sliding window)
- WebSocket connections are also authenticated and proxied
- Paperclip's internal port is not exposed publicly

## TLS / HTTPS

Put a TLS terminator in front of the gateway (e.g., Caddy, nginx, Cloudflare tunnel) and set `GATEWAY_COOKIE_SECURE=true`.
