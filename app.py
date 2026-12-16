import json, os, threading, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SOURCES = [
    "https://api.ipify.org?format=json",
    "https://api64.ipify.org?format=json",
    "https://ifconfig.me/ip",
    "https://icanhazip.com/",
    "https://checkip.amazonaws.com/",
    "https://ipinfo.io/ip",
]

def fetch(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "runway-exit-check/1.0"})
        with urllib.request.urlopen(req, timeout=6) as r:
            body = r.read().decode("utf-8", "replace").strip()
        try:
            return json.loads(body).get("ip", body)
        except Exception:
            return body.splitlines()[0].strip() if body else ""
    except Exception as e:
        return "error: " + type(e).__name__ + ": " + str(e)

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/healthz"):
            data, ctype = b"ok\n", "text/plain; charset=utf-8"
        elif path == "/exit":
            with ThreadPoolExecutor(max_workers=len(SOURCES)) as ex:
                results = dict(zip(SOURCES, ex.map(fetch, SOURCES)))
            payload = {"time_utc": datetime.now(timezone.utc).isoformat(), "sources": results}
            data = (json.dumps(payload, indent=2) + "\n").encode()
            ctype = "application/json; charset=utf-8"
        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"not found\n")
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, fmt, *args):
        print(self.address_string(), fmt % args, flush=True)

if __name__ == "__main__":
    ports = {8080, 80}
    try:
        ports.add(int(os.environ.get("PORT", "8080")))
    except ValueError:
        pass
    servers = []
    for p in sorted(ports):
        try:
            s = ThreadingHTTPServer(("0.0.0.0", p), H)
        except OSError as e:
            print("skip port", p, e, flush=True)
            continue
        servers.append(s)
        print("listening on", p, flush=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()
    if not servers:
        raise SystemExit("no port could be bound")
    threading.Event().wait()
