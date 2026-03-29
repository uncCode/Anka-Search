import json
import os
import re
import threading
from hashlib import sha256
from pathlib import Path
from typing import Dict, List, Optional, Set

from app.crypto import CryptoManager

STORAGE_PATH = Path("storage")
MANIFEST_PATH = STORAGE_PATH / "manifest.json"
WORD_PATTERN = re.compile(r"\w+", re.UNICODE)


class InvertedIndex:
    """Encrypted page store plus in-memory inverted index for fast search."""

    def __init__(self, crypto: CryptoManager):
        self.crypto = crypto
        self.index: Dict[str, Set[str]] = {}
        self.manifest: Dict[str, str] = {}
        self.url_lock = threading.Lock()
        STORAGE_PATH.mkdir(exist_ok=True)
        self._load_manifest()

    def _load_manifest(self) -> None:
        """Load the URL-to-file manifest from disk."""
        if not MANIFEST_PATH.exists():
            self.manifest = {}
            return
        with open(MANIFEST_PATH, "r", encoding="utf-8") as handle:
            try:
                self.manifest = json.load(handle)
            except json.JSONDecodeError:
                self.manifest = {}

    def _save_manifest(self) -> None:
        """Persist the URL-to-file manifest to disk."""
        with open(MANIFEST_PATH, "w", encoding="utf-8") as handle:
            json.dump(self.manifest, handle, indent=2)

    @staticmethod
    def _canonical_filename(url: str) -> str:
        """Create a deterministic file name for a URL by hashing it."""
        return sha256(url.encode("utf-8")).hexdigest() + ".bin"

    def _tokenize(self, text: str) -> List[str]:
        """Extract normalized words from plaintext for indexing."""
        tokens = WORD_PATTERN.findall(text.lower())
        return [token for token in tokens if len(token) > 1]

    def save_document(self, url: str, plaintext: str) -> None:
        """Encrypt content, persist it securely, and update the inverted index."""
        encrypted = self.crypto.encrypt(plaintext.encode("utf-8"))
        filename = STORAGE_PATH / self._canonical_filename(url)
        with open(filename, "wb") as file_handle:
            file_handle.write(encrypted)

        self.manifest[filename.name] = url
        self._save_manifest()
        self._index_document(url, plaintext)
        self.crypto.refresh_hash(url, plaintext.encode("utf-8"))

    def _index_document(self, url: str, text: str) -> None:
        tokens = self._tokenize(text)
        with self.url_lock:
            for token in tokens:
                self.index.setdefault(token, set()).add(url)

    def load_document(self, url: str) -> Optional[str]:
        """Decrypt and return content for a stored URL."""
        filename = STORAGE_PATH / self._canonical_filename(url)
        if not filename.exists():
            return None
        with open(filename, "rb") as file_handle:
            encrypted = file_handle.read()
        decrypted = self.crypto.decrypt(encrypted)
        return decrypted.decode("utf-8", errors="replace")

    def search(self, query: str, limit: int = 20) -> List[Dict[str, str]]:
        """Search index for matching URLs and return snippet summaries."""
        tokens = self._tokenize(query)
        if not tokens:
            return []
        with self.url_lock:
            result_sets = [self.index.get(token, set()) for token in tokens]
            matched_urls = set.intersection(*result_sets) if result_sets else set()

        results = []
        for url in sorted(matched_urls)[:limit]:
            content = self.load_document(url) or ""
            results.append(
                {
                    "url": url,
                    "hash": self.crypto.get_hash(url) or "",
                    "snippet": self._build_snippet(content, tokens),
                }
            )
        return results

    def _build_snippet(self, content: str, tokens: List[str]) -> str:
        """Return a short content snippet around the first matching token."""
        lower_content = content.lower()
        for token in tokens:
            index = lower_content.find(token)
            if index >= 0:
                start = max(0, index - 80)
                end = min(len(content), index + 120)
                return content[start:end].replace("\n", " ")
        return content[:180].replace("\n", " ")

    def refresh_all_hashes(self) -> None:
        """Recompute SHA-256 hashes for all stored documents every interval."""
        for file_path in STORAGE_PATH.glob("*.bin"):
            url = self.manifest.get(file_path.name)
            if not url:
                continue
            try:
                with open(file_path, "rb") as file_handle:
                    encrypted = file_handle.read()
                plaintext = self.crypto.decrypt(encrypted)
                decoded = plaintext.decode("utf-8", errors="replace")
                self.crypto.refresh_hash(url, decoded.encode("utf-8"))
            except Exception:
                continue
