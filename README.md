# VLESS Gateway

A VLESS over WebSocket proxy tunnel with a management panel, deployable on Railway for free.

## How it works

The gateway implements the VLESS protocol tunneled over WebSocket. Traffic from clients (v2rayNG, NekoBox, etc.) arrives as WebSocket messages, the VLESS header is parsed to extract the target address, and the gateway relays data between the client and the destination TCP connection.

## Quick Deploy to Railway

1. Push this repo to GitHub
2. Go to [railway.app](https://railway.app) → New Project → Deploy from GitHub repo
3. Select this repo
4. Railway auto-detects Python and runs `python main.py`

### Environment variables (set in Railway dashboard)

| Variable | Default | Description |
|---|---|---|
| `ADMIN_PASSWORD` | `admin` | Panel login password — **change this!** |
| `SECRET_KEY` | auto-generated | Salt for password hashing. Set a fixed value to survive restarts. |
| `PORT` | `8000` | Set automatically by Railway. |

After deploy, Railway gives you a public URL like `https://your-app.up.railway.app`.

- Panel login: `https://your-app.up.railway.app/login`
- Default password: `admin` — change it immediately in the Security tab

## Client setup

1. Install **v2rayNG** (Android) or **NekoBox** (Android/Desktop)
2. Go to the Inbounds page → Add → set a name and data limit → Create
3. Copy the VLESS link or scan the QR code
4. Import the link into your client app and connect

## Architecture

```
Client (v2rayNG/NekoBox)
    │  VLESS over WebSocket (TLS via Railway)
    ▼
Gateway (FastAPI + uvicorn)
    │  asyncio TCP relay
    ▼
Target server (e.g. google.com:443)
```

**Stack:** Python, FastAPI, uvicorn, httpx, psutil  
**Protocol:** VLESS over WebSocket  
**Panel:** Single-file Python server with embedded HTML/JS

## Notes

- Data quotas are stored in memory — they reset on server restart. For persistence, add a database.
- The keep-alive task pings `/health` every 10 minutes to prevent Railway from sleeping.
- For better latency, choose a Railway region closest to your users.
