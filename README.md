# Free Fire OB56 Token API on Vercel

## Deploy
1. Upload this folder to a private GitHub repository.
2. Import the repository in Vercel.
3. Set the project framework to Other if auto-detection asks.
4. Deploy and test the `/token` route.

## Dependencies
Installed from `requirements.txt`: Flask, httpx, pycryptodome.

## Important
The source accepts account credentials in a GET query string and disables TLS certificate
verification for outbound HTTP. Do not expose this endpoint publicly as-is: URLs may be
recorded in browser, proxy, CDN, and request logs. Add authentication/rate limits and
change credential submission to POST; enable certificate verification before production.

## Anti-spam (in-memory, per instance)
- Token cache per uid/password (`TOKEN_CACHE_TTL`, default 3600s); duplicate concurrent requests share one login.
- Rate limit: `RATE_LIMIT` req/`RATE_WINDOW`s per IP (default 10/60), `UID_RATE_LIMIT` upstream logins per uid (default 5/60).
- Upstream 429 is remembered and returned as 429 + `Retry-After` without calling upstream (`UPSTREAM_BACKOFF`).
- Set `API_KEY` and send it as `X-API-Key`. `POST /token` with JSON `{uid, password}` is supported so credentials stay out of URLs.
- On Vercel serverless the state is per instance and short-lived; use Redis or a long-running host for strict limits.
