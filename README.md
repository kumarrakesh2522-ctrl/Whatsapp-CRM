# Agenvy PVT. LTD. — Commercial WhatsApp CRM

Enterprise WhatsApp CRM with a Shared Team Inbox, Deal Pipeline, AI Reply Copilot, Campaigns, Templates, Reports, and Meta WhatsApp Cloud API webhook support.

## Quick Start (All-Network Commercial Mode)

```bash
cp .env.example .env
node server.js
```

The server binds to `0.0.0.0:3000` by default.

## Docker Compose

```bash
docker compose up -d --build
```

## Starter Commercial Credentials

| Role | Email | Password |
| :--- | :--- | :--- |
| Super Admin | `admin@agenvy.com` | `Agenvy@2026` |
| Sales Manager | `pranav@agenvy.com` | `Sales@2026` |
| Account Executive | `priya@agenvy.com` | `Team@2026` |
| Support Lead | `ananya@agenvy.com` | `Support@2026` |

> **Security Note:** Rotate starter passwords and set a strong `SESSION_SECRET` in `.env` before deploying to production.
