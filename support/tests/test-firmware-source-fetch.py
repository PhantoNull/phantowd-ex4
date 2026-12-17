# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

from collections import Counter
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest


SUPPORT = Path(__file__).resolve().parents[1]
FETCH = SUPPORT / "container/fetch-firmware-source.sh"
CONTENT = b"known firmware source fixture\n"
DIGEST = hashlib.sha256(CONTENT).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        with self.server.lock:
            index = self.server.requests[self.path]
            self.server.requests[self.path] += 1
        reply = self.server.replies[min(index, len(self.server.replies) - 1)]
        status, data, headers = reply
        if self.server.barrier:
            self.server.barrier.wait(timeout=6)
        self.send_response(status)
        if "Content-Length" not in headers:
            self.send_header("Content-Length", str(len(data)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def log_message(self, *args):
        pass


class FirmwareSourceFetch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        certificates = tempfile.TemporaryDirectory()
        cls.addClassCleanup(certificates.cleanup)
        cls.cert = Path(certificates.name) / "cert.pem"
        key = cls.cert.with_name("key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1",
             "-days", "1", "-keyout", str(key), "-out", str(cls.cert)],
            check=True, capture_output=True,
        )
        cls.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.tls.load_cert_chain(cls.cert, key)

    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.target = Path(workspace.name) / "source.tar.xz"
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        server.socket = self.tls.wrap_socket(server.socket, server_side=True)
        server.requests = Counter()
        server.lock = threading.Lock()
        server.barrier = None
        server.replies = [(200, CONTENT, {})]
        self.server = server
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.url = f"https://127.0.0.1:{server.server_port}/source"
        self.env = dict(os.environ, CURL_CA_BUNDLE=str(self.cert),
                        NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")

    def command(self):
        return ["sh", str(FETCH), self.url, str(self.target), DIGEST]

    def fetch(self):
        return subprocess.run(self.command(), env=self.env, capture_output=True,
                              timeout=15)

    def assertNoTemporary(self):
        self.assertEqual(list(self.target.parent.glob("*.part.*")), [])

    def test_retries_429_then_uses_verified_cached_bytes(self):
        self.server.replies = [
            (429, b"rate limited", {"Retry-After": "1"}), (200, CONTENT, {}),
        ]
        self.assertEqual(self.fetch().returncode, 0)
        self.assertEqual(self.target.read_bytes(), CONTENT)
        self.assertEqual(self.fetch().returncode, 0)
        self.assertEqual(self.server.requests, {"/source": 2})
        self.assertNoTemporary()

    def test_permanent_http_failure_leaves_no_cache(self):
        self.server.replies = [(404, b"missing", {})]
        result = self.fetch()
        self.assertEqual(result.returncode, 22)
        self.assertEqual(self.server.requests, {"/source": 1})
        self.assertFalse(self.target.exists())
        self.assertNoTemporary()

    def test_truncated_transfer_never_publishes(self):
        self.server.replies = [(200, b"truncated", {"Content-Length": "200"})]
        self.assertNotEqual(self.fetch().returncode, 0)
        self.assertFalse(self.target.exists())
        self.assertNoTemporary()

    def test_wrong_hash_refuses_new_and_existing_bytes(self):
        self.server.replies = [(200, b"different bytes", {})]
        self.assertEqual(self.fetch().returncode, 1)
        self.assertFalse(self.target.exists())
        self.target.write_bytes(b"older invalid cache file")
        self.assertEqual(self.fetch().returncode, 1)
        self.assertEqual(self.target.read_bytes(), b"older invalid cache file")
        self.assertEqual(self.server.requests, {"/source": 1})
        self.assertNoTemporary()

    def test_redirect_to_plain_http_is_refused(self):
        redirect = "http:" + self.url[len("https:"):]
        self.server.replies = [(302, b"", {"Location": redirect})]
        self.assertNotEqual(self.fetch().returncode, 0)
        self.assertEqual(self.server.requests, {"/source": 1})
        self.assertFalse(self.target.exists())
        self.assertNoTemporary()

    def test_concurrent_fetches_publish_one_verified_file(self):
        self.server.barrier = threading.Barrier(2)
        processes = [
            subprocess.Popen(self.command(), env=self.env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for _ in range(2)
        ]
        for process in processes:
            self.addCleanup(process.wait, timeout=15)
        for process in processes:
            _, error = process.communicate(timeout=15)
            self.assertEqual(process.returncode, 0, error)
        self.assertEqual(self.server.requests, {"/source": 2})
        self.assertEqual(self.target.read_bytes(), CONTENT)
        self.assertNoTemporary()


if __name__ == "__main__":
    unittest.main()
