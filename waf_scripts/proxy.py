"""Reverse proxy that scores every request with the trained model and blocks attacks.

    client -> WAF (this, :8080) -> upstream app (Backend/backend.py, :8000)
"""

import logging
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import joblib
import pandas as pd
import requests

from waf_scripts import config
from waf_scripts.database import init_db, log_attack
from waf_scripts.features import FEATURE_NAMES, detect_attack_type, extract_features

config.LOGS_DIR.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler(config.ACCESS_LOG, encoding="utf-8"),
        logging.StreamHandler(),
    ],
)
log = logging.getLogger("waf")

attack_log = logging.getLogger("waf.attack")
attack_log.propagate = False
_attack_handler = logging.FileHandler(config.ATTACK_LOG, encoding="utf-8")
_attack_handler.setFormatter(logging.Formatter("%(asctime)s - %(message)s"))
attack_log.addHandler(_attack_handler)

# Headers that describe a single hop and must not be forwarded (RFC 9110 §7.6.1),
# plus ones `requests` invalidates by transparently decoding/re-framing the body.
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
    "trailer", "transfer-encoding", "upgrade", "host", "content-length", "content-encoding",
}

MODEL = None
SESSION = requests.Session()


def load_model():
    if not config.MODEL_PATH.exists():
        sys.exit(f"No model at {config.MODEL_PATH} - run `python -m waf_scripts.train_model` first.")
    model = joblib.load(config.MODEL_PATH)
    trained_on = list(getattr(model, "feature_names_in_", []))
    if trained_on != FEATURE_NAMES:
        sys.exit("Model was trained on different features - retrain it (data_loader, then train_model).")
    return model


class WAFHandler(BaseHTTPRequestHandler):
    server_version = "AI-WAF/1.0"

    def log_message(self, fmt, *args):  # route http.server's own logging through ours
        log.debug("%s - %s", self.client_address[0], fmt % args)

    # Every method goes through the same inspection pipeline.
    def do_GET(self):
        self.handle_request()

    do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = do_GET

    def read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length > config.MAX_BODY_BYTES:
            raise ValueError("body too large")
        return self.rfile.read(length) if length else b""

    def handle_request(self):
        ip = self.client_address[0]
        try:
            body = self.read_body()
        except ValueError:
            self.send_error(413, "Request body too large")
            return

        body_text = body.decode("utf-8", errors="replace")
        path_only = urlsplit(self.path).path

        if path_only in config.ALLOWLIST_PATHS:
            log.info(f"{ip} {self.command} {self.path} -> allowlisted")
            self.forward(body)
            return

        try:
            features = pd.DataFrame([extract_features(self.path, body_text)], columns=FEATURE_NAMES)
            score = float(MODEL.predict_proba(features)[0][1])
        except Exception:
            log.exception("Scoring failed; blocking request (fail closed)")
            self.send_blocked()
            return

        if score >= config.BLOCK_THRESHOLD:
            attack_type = detect_attack_type(self.path, body_text)
            request_repr = self.path + (f" [body: {body_text[:500]}]" if body_text else "")
            attack_log.warning(
                f"BLOCKED ip={ip} method={self.command} type={attack_type} "
                f"score={score:.3f} request={request_repr}"
            )
            log.info(f"{ip} {self.command} {self.path} -> BLOCKED ({attack_type}, {score:.3f})")
            try:
                log_attack(ip, self.command, request_repr, attack_type, score)
            except Exception:
                log.exception("Failed to record attack in database")  # still block
            self.send_blocked()
            return

        log.info(f"{ip} {self.command} {self.path} -> allowed ({score:.3f})")
        self.forward(body)

    def forward(self, body: bytes):
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}
        headers["X-Forwarded-For"] = self.client_address[0]
        try:
            upstream = SESSION.request(
                self.command,
                config.UPSTREAM_URL + self.path,
                headers=headers,
                data=body or None,
                timeout=10,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            log.error(f"Upstream error: {e}")
            self.send_error(502, "Upstream server error")
            return

        content = upstream.content
        self.send_response(upstream.status_code)
        for name, value in upstream.headers.items():
            if name.lower() not in HOP_BY_HOP and name.lower() not in ("server", "date"):
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def send_blocked(self):
        try:
            page = config.BLOCKED_PAGE.read_bytes()
        except OSError:
            page = b"Blocked by WAF"
        self.send_response(403)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(page)


def run():
    global MODEL
    MODEL = load_model()
    init_db()
    server = ThreadingHTTPServer((config.WAF_HOST, config.WAF_PORT), WAFHandler)
    log.info(
        f"WAF listening on http://{config.WAF_HOST}:{config.WAF_PORT} -> {config.UPSTREAM_URL} "
        f"(threshold {config.BLOCK_THRESHOLD})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Shutting down WAF")
    finally:
        server.server_close()


if __name__ == "__main__":
    run()
