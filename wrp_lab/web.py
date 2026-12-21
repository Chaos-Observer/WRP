"""Local identity-bound browser bridge."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import mimetypes
from .harbor import HOST, config, digest, rpc, snapshot


def serve_ui(root, actor):
    cfg = config(root)
    port = cfg["ports"][actor]
    host = f"{HOST}:{port}"
    other = "b" if actor == "a" else "a"
    token = secrets.token_hex(24)
    html = (Path(__file__).with_name("harbor.html").read_text(encoding="utf8")
            .replace("__TOKEN__", token).replace("__OTHER__", str(cfg["ports"][other]))
            .replace("__NAME__", actor.upper())).encode()
    orbit = Path(__file__).with_name("orbit")
    orbit_html = (orbit / "index.html").read_text(encoding="utf8").replace("__NAME__", actor.upper()).replace("__OTHER__", str(cfg["ports"][other])).encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, data, code=200, mime=None):
            page = isinstance(data, bytes)
            if not page:
                data = json.dumps(data, default=lambda b: b.hex()).encode()
            self.send_response(code)
            self.send_header("Content-Type", mime or (("text/html" if page else "application/json") + "; charset=utf-8"))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                             "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.headers.get("Host") != host:
                return self.send_error(403)
            if self.path == "/":
                return self.respond(html)
            if self.path in ("/orbit", "/orbit/"):
                return self.respond(orbit_html)
            if self.path.startswith("/orbit/"):
                name = self.path[len("/orbit/"):]
                # Serve only direct, known scene resources. No arbitrary paths or queries.
                allowed = {"scene.js", "orbit.css", "vendor/three.module.min.js", "vendor/LICENSE",
                           "sea.jpg", "cloud.jpg", "lights.jpg", "sky.jpg", "moon.jpg"}
                allowed.update(f"{kind}{n}.png" for kind in ("wall", "lit") for n in range(3))
                if name not in allowed:
                    return self.send_error(404)
                mime = "text/javascript; charset=utf-8" if name.endswith(".js") else mimetypes.guess_type(name)[0] or "application/octet-stream"
                return self.respond((orbit / name).read_bytes(), mime=mime)
            if self.path != "/state":
                return self.send_error(404)
            try:
                self.respond(snapshot(root, actor))
            except Exception:
                self.respond({"status": "OFFLINE"}, 503)

        def do_POST(self):
            if (self.path != "/act" or self.headers.get("Host") != host
                    or self.headers.get("Origin") != "http://" + host
                    or self.headers.get("X-Harbor") != token):
                return self.send_error(403)
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if not 0 < n <= 1024:
                    raise ValueError
                cmd = json.loads(self.rfile.read(n))
                if type(cmd) is not dict or cmd.get("action") not in ("Start","Finish","Adopt","Publish"):
                    raise ValueError
                if cmd["action"] == "Finish":
                    cmd["result"] = digest(["trial", cmd["task"], cmd.pop("version")])
            except (ValueError, TypeError, KeyError):
                return self.send_error(400)
            try:
                self.respond(rpc(root, actor, cmd))
            except Exception:
                self.respond({"status":"UNKNOWN"}, 503)

    print("http://" + host, flush=True)
    with ThreadingHTTPServer((HOST, port), Handler) as web:
        web.serve_forever()
