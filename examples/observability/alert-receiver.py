"""Private test origin and Alertmanager v2 delivery witness, not a notification service."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json

received = set()


class Receiver(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(3)

    def do_GET(self):
        body = json.dumps(sorted(received)).encode() if self.path == "/received" else b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if self.path != "/api/v2/alerts" or not 0 < size <= 65536:
            self.send_error(400)
            return
        alerts = json.loads(self.rfile.read(size))
        for alert in alerts:
            labels = alert["labels"]
            if (labels.get("job") == "fluxheim" and labels.get("instance") == "127.0.0.1:9091"
                    and labels.get("lane") == "ordinary"
                    and labels.get("alertname") in {"FluxheimLogSinkFailure", "FluxheimLogWorkerUnavailable"}):
                received.add(labels["alertname"])
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


HTTPServer(("0.0.0.0", 8081), Receiver).serve_forever()
