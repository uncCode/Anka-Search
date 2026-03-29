import os
import threading
from hashlib import sha256
from typing import Optional

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class CryptoManager:
    """Secure AES-256 encryption manager and periodic content hashing."""

    def __init__(self, key: Optional[bytes] = None, refresh_interval: int = 30):
        # Use environment variable if provided, otherwise generate a secure random key.
        self.key = key or os.environ.get("SEARCH_ENGINE_AES_KEY")
        if isinstance(self.key, str):
            self.key = self.key.encode("utf-8")

        if not self.key or len(self.key) not in {16, 24, 32}:
            # AES-256 requires a 32-byte key. Use a securely generated fallback key if not supplied.
            self.key = os.urandom(32)

        self.refresh_interval = refresh_interval
        self._hash_lock = threading.Lock()
        self.hash_map = {}

    def _get_cipher(self, iv: bytes):
        return Cipher(
            algorithms.AES(self.key),
            modes.CBC(iv),
            backend=default_backend(),
        )

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt plaintext with AES-256 and return IV + ciphertext."""
        iv = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        encryptor = self._get_cipher(iv).encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
        return iv + ciphertext

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt AES-256 encrypted data and return original plaintext."""
        iv = ciphertext[:16]
        actual_cipher = ciphertext[16:]
        decryptor = self._get_cipher(iv).decryptor()
        padded_plaintext = decryptor.update(actual_cipher) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded_plaintext) + unpadder.finalize()

    @staticmethod
    def hash_content(data: bytes) -> str:
        """Compute SHA-256 fingerprint for content integrity checking."""
        return sha256(data).hexdigest()

    def refresh_hash(self, url: str, data: bytes) -> str:
        """Update internal hash for a specific stored page."""
        content_hash = self.hash_content(data)
        with self._hash_lock:
            self.hash_map[url] = content_hash
        return content_hash

    def get_hash(self, url: str) -> Optional[str]:
        """Retrieve the latest SHA-256 hash for a stored page."""
        with self._hash_lock:
            return self.hash_map.get(url)
