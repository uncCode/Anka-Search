# Anka-Search

Anka Search is a secure, anonymous web crawler and REST search API built for Fly.io deployment.

## Features

- Multi-threaded crawler with Tor/SOCKS5 proxy support
- Sitemap discovery and link queue management
- AES-256 encrypted storage for all crawled page content
- SHA-256 content hashing refreshed every 30 seconds
- Inverted keyword index for fast search queries
- FastAPI-based stateless REST API with no IP logging
- Docker and Fly.io deployment ready

## Files

- `app/main.py` - API entrypoint and service startup
- `app/crawler.py` - Tor-based multi-threaded crawler
- `app/index.py` - encrypted storage and inverted index
- `app/crypto.py` - AES-256 encryption and SHA-256 hashing
- `Dockerfile` - container build instructions
- `fly.toml` - Fly.io configuration
- `requirements.txt` - Python dependencies

## Usage

1. Build the container:

```bash
docker build -t anka-search .
```

2. Run the service locally:

```bash
docker run -p 8000:8000 \
  -e CRAWLER_THREADS=4 \
  -e CRAWLER_SEED_URL="https://example.com" \
  -e SEARCH_ENGINE_AES_KEY="$(python - <<'PY'
import secrets
print(secrets.token_hex(16))
PY)" \
  anka-search
```

- Ensure Tor is available locally on `127.0.0.1:9050` or set `TOR_PROXY_URL` to a SOCKS5 proxy endpoint.

## API Endpoints

- `POST /crawl` - enqueue a URL to crawl
- `GET /search?q=<query>` - search the encrypted index
- `GET /health` - verify service health

### Example query

```bash
curl -X POST http://localhost:8000/crawl \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'

curl "http://localhost:8000/search?q=example"
```

## Fly.io Deployment

Deploy using Fly.io with the provided configuration:

```bash
fly deploy
```

## Security Notes

- All crawled pages are stored encrypted using AES-256.
- The API is stateless and avoids access logging of client requests.
- All outbound crawler traffic is routed through Tor.
