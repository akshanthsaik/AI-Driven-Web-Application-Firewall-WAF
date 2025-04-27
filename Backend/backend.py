"""Demo application that the WAF protects. Every request that reaches it was allowed."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ALLOWED_PAGE = Path(__file__).resolve().parent / "allowed.html"


class BackendHandler(BaseHTTPRequestHandler):
    def respond(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)  # drain the body so the connection stays sane
        page = ALLOWED_PAGE.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(page)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = respond


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8000), BackendHandler)
    print("Demo backend running on http://127.0.0.1:8000 (send traffic through the WAF on :8080)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
