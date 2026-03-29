import logging
import os
import threading
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, HttpUrl
from starlette.middleware.cors import CORSMiddleware

from app.crypto import CryptoManager
from app.crawler import Crawler
from app.index import InvertedIndex

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
# Turn off access logs to avoid capturing client IPs in server output.
logging.getLogger("uvicorn.access").disabled = True
logger = logging.getLogger("app.main")

app = FastAPI(title="Anka Secure Search API", docs_url="/docs", redoc_url="/redoc")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

class CrawlRequest(BaseModel):
    url: HttpUrl

class SearchResponseItem(BaseModel):
    url: str
    hash: str
    snippet: str

class SearchResponse(BaseModel):
    query: str
    results: List[SearchResponseItem]

crypto_manager = CryptoManager()
index = InvertedIndex(crypto_manager)
crawler = Crawler(
    index=index,
    num_threads=int(os.environ.get("CRAWLER_THREADS", "4")),
    tor_proxy=os.environ.get("TOR_PROXY_URL"),
)


@app.on_event("startup")
def startup_event() -> None:
    """Start all background services and the crawler threads."""
    seed_urls = set()
    seed = os.environ.get("CRAWLER_SEED_URL")
    if seed:
        seed_urls.add(seed)
    crawler.start(seed_urls=seed_urls)
    threading.Thread(target=_hash_refresh_loop, daemon=True).start()
    logger.info("Anka search service started with %s crawler threads.", crawler.num_threads)


def _hash_refresh_loop() -> None:
    """Periodically refresh SHA-256 hashes of stored content."""
    while True:
        index.refresh_all_hashes()
        logger.debug("Refreshed content hashes for stored documents.")
        threading.Event().wait(30)


@app.post("/crawl", status_code=202)
def crawl_url(payload: CrawlRequest) -> dict:
    """Accept a crawl request and enqueue the URL for processing."""
    crawler.enqueue(str(payload.url))
    return {"status": "queued", "url": str(payload.url)}


@app.get("/search", response_model=SearchResponse)
def search(q: str = Query(..., min_length=2, description="Search query string.")) -> SearchResponse:
    """Search the encrypted index and return matching URLs with snippets."""
    results = index.search(q)
    if not results:
        raise HTTPException(status_code=404, detail="No results found for the query.")
    return SearchResponse(query=q, results=[SearchResponseItem(**item) for item in results])


@app.get("/health")
def health_check() -> dict:
    """Simple health endpoint that does not log client IPs."""
    return {"status": "ok", "crawler_queue_size": crawler.queue.qsize()}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "8000")),
        access_log=False,
        log_config=None,
    )
