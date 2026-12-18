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
