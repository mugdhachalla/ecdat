"""
In-process TLS test server helper. Not a test module itself (pytest only
collects test_*.py) -- lets test_tls_observer.py and test_pipeline_integration.py
exercise a real handshake without requiring Docker.
"""

from pathlib import Path
import socket
import ssl
import threading
import time

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class InProcessTLSServer:
    """A minimal, real TLS server bound to an ephemeral localhost port."""

    def __init__(self, cert_path=None, key_path=None, min_version=None, max_version=None, ciphers=None):
        self.cert_path = str(cert_path or FIXTURES_DIR / "server.crt")
        self.key_path = str(key_path or FIXTURES_DIR / "server.key")

        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(self.cert_path, self.key_path)
        if min_version is not None:
            self._ctx.minimum_version = min_version
        if max_version is not None:
            self._ctx.maximum_version = max_version
        if ciphers is not None:
            self._ctx.set_ciphers(ciphers)

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port = self._sock.getsockname()[1]
        self.endpoint = f"127.0.0.1:{self.port}"

        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        time.sleep(0.05)

    def _serve(self):
        self._sock.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                with self._ctx.wrap_socket(conn, server_side=True):
                    time.sleep(0.2)
            except Exception:
                pass

    def close(self):
        self._stop = True
        self._sock.close()
        self._thread.join(timeout=1)

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
