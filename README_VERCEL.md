# Nitro Proxy Vercel Version

This build removes Telegram polling and `python-telegram-bot`. Vercel runs serverless HTTP functions, so the Telegram bots are replaced by REST API endpoints.

## Deploy

1. Upload this folder to Vercel as a Python project.
2. Add environment variables:

```text
API_SECRET=choose-a-strong-secret
OWNER_ID=8062082047
PROXY_PUBLIC_HOST=your-vps-ip-or-domain
```

`PROXY_PUBLIC_HOST` is optional for the web page, but set it when the real proxy ports run somewhere else, such as a VPS.

## API

Create license keys:

```bash
curl -X POST "https://YOUR-VERCEL-URL/api/keys" \
  -H "content-type: application/json" \
  -H "x-api-key: API_SECRET" \
  -d '{"count":1,"days":30,"admin_id":"8062082047"}'
```

List keys:

```bash
curl "https://YOUR-VERCEL-URL/api/keys" -H "x-api-key: API_SECRET"
```

Activate key:

```bash
curl -X POST "https://YOUR-VERCEL-URL/api/activate" \
  -H "content-type: application/json" \
  -d '{"key":"XXXX-XXXX-XXXX","ip":"1.2.3.4","device_token":"device-123","user_id":"user-1"}'
```

Check status:

```bash
curl -X POST "https://YOUR-VERCEL-URL/api/status" \
  -H "content-type: application/json" \
  -d '{"ip":"1.2.3.4","device_token":"device-123"}'
```

Update mod safety:

```bash
curl -X POST "https://YOUR-VERCEL-URL/api/mod_safety/9999" \
  -H "content-type: application/json" \
  -H "x-api-key: API_SECRET" \
  -d '{"status":"safe"}'
```

## Important Limitations

Vercel cannot run raw TCP proxy listeners on ports `9995-9999`, and serverless filesystem writes are not durable long-term. This version is suitable for the mini app/API layer. Run the actual mitmproxy ports on a VPS and set `PROXY_PUBLIC_HOST` to that VPS IP/domain.
