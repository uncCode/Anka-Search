import logging
import os
import threading
import time
import urllib.parse
from queue import Queue
from typing import Optional, Set

import requests
from bs4 import BeautifulSoup

from app.index import InvertedIndex

DEFAULT_TOR_PROXY = "socks5h://127.0.0.1:9050"


class RateLimiter:
    """Simple rate limiter to avoid overloading target sites."""

    def __init__(self, min_interval: float = 1.0):
        self.min_interval = min_interval
        self.lock = threading.Lock()
        self.last_request = 0.0

    def wait(self) -> None:
        with self.lock:
            elapsed = time.monotonic() - self.last_request
            if elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self.last_request = time.monotonic()


class Crawler:
    """Multi-threaded crawler with sitemap discovery and Tor proxy support."""

    def __init__(self, index: InvertedIndex, num_threads: int = 4, tor_proxy: Optional[str] = None):
        self.index = index
        self.num_threads = max(1, num_threads)
        self.proxy = tor_proxy or os.environ.get("TOR_PROXY_URL") or DEFAULT_TOR_PROXY
        self.queue = Queue()
        self.visited: Set[str] = set()
        self.lock = threading.Lock()
        self.rate_limiter = RateLimiter(min_interval=1.2)
        self.session = requests.Session()
        self.session.proxies = {
            "http": self.proxy,
            "https": self.proxy,
        }
        self.session.headers.update(
            {
                "User-Agent": "AnkaSecureCrawler/1.0",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            }
        )
        self.threads = []
        self.shutdown_flag = threading.Event()
        self.logger = logging.getLogger("app.crawler")

    @staticmethod
    def normalize_url(base: str, link: str) -> Optional[str]:
        """Build an absolute URL and normalize supported web schemes."""
        if not link:
            return None
        parsed = urllib.parse.urljoin(base, link)
        normalized = urllib.parse.urlparse(parsed)
        if normalized.scheme not in {"http", "https"}:
            return None
        return normalized.geturl().split("#")[0]

    def enqueue(self, url: str) -> None:
        """Add a URL to the queue if it has not already been visited."""
        with self.lock:
            if url in self.visited:
                return
            self.visited.add(url)
            self.queue.put(url)
            self.logger.debug("Queued URL: %s", url)

    def discover_sitemap(self, base_url: str) -> None:
        """Discover sitemap.xml and add found URLs to the crawl queue."""
        root = urllib.parse.urlparse(base_url)
        sitemap_url = f"{root.scheme}://{root.netloc}/sitemap.xml"
        self.logger.info("Attempting sitemap discovery at %s", sitemap_url)
        try:
            response = self._fetch(sitemap_url)
            if response and response.status_code == 200:
                content = response.text
                soup = BeautifulSoup(content, "xml")
                for loc in soup.find_all("loc"):
                    url = loc.text.strip()
                    if url:
                        self.enqueue(url)
        except Exception as exc:
            self.logger.debug("Sitemap discovery failed: %s", exc)

    def _fetch(self, url: str, retries: int = 3, timeout: float = 15.0) -> Optional[requests.Response]:
        """Perform an HTTP GET over Tor with retry and rate limiting."""
        for attempt in range(1, retries + 1):
            try:
                self.rate_limiter.wait()
                response = self.session.get(url, timeout=timeout, allow_redirects=True)
                if response.status_code < 400:
                    return response
                self.logger.debug("Non-success status %s for %s", response.status_code, url)
            except requests.RequestException as exc:
                self.logger.debug("Fetch attempt %d for %s failed: %s", attempt, url, exc)
                time.sleep(attempt * 1.5)
        return None

    def _extract_links(self, base_url: str, html: str) -> Set[str]:
        """Parse HTML and return a sanitized set of absolute links."""
        links = set()
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all(["a", "link", "script", "img"]):
            href = tag.get("href") or tag.get("src")
            candidate = self.normalize_url(base_url, href)
            if candidate:
                links.add(candidate)
        return links

    def worker(self) -> None:
        """Thread worker to process queued URLs until shutdown."""
        while not self.shutdown_flag.is_set():
            try:
                url = self.queue.get(timeout=2)
            except Exception:
                continue
            try:
                self.process_url(url)
            except Exception as exc:
                self.logger.error("Crawler worker error for %s: %s", url, exc)
            finally:
                self.queue.task_done()

    def process_url(self, url: str) -> None:
        """Fetch a page, discover new links, and store its encrypted content."""
        self.logger.info("Processing URL: %s", url)
        response = self._fetch(url)
        if not response or "text/html" not in response.headers.get("Content-Type", ""):
            return
        html_text = response.text
        self.index.save_document(url, html_text)
        for link in self._extract_links(url, html_text):
            self.enqueue(link)

    def start(self, seed_urls: Optional[Set[str]] = None) -> None:
        """Start crawler threads and schedule sitemap discovery for seed URLs."""
        for i in range(self.num_threads):
            thread = threading.Thread(target=self.worker, name=f"crawler-{i}", daemon=True)
            thread.start()
            self.threads.append(thread)
        if seed_urls:
            for url in seed_urls:
                self.enqueue(url)
                self.discover_sitemap(url)

    def stop(self) -> None:
        """Signal all workers to stop gracefully."""
        self.shutdown_flag.set()
        for thread in self.threads:
            thread.join(timeout=2)
