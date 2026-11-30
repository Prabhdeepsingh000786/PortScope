import os
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = int(os.environ.get("PORT", 8000))

HTML = """
<!DOCTYPE html>
<html>
<head>
<title>PortScope Security Demo</title>
<style>
body {
    background: #0b1120;
    color: white;
    font-family: Arial;
    text-align: center;
    padding: 70px 20px;
}
.card {
    background: #17243a;
    padding: 30px;
    border-radius: 15px;
    max-width: 600px;
    margin: auto;
}
h1 { color: #38bdf8; }
button {
    background: #0284c7;
    color: white;
    padding: 12px 25px;
    border: none;
    border-radius: 8px;
    cursor: pointer;
}
</style>
</head>
<body>
<div class="card">
<h1>PortScope</h1>
<h3>Network Port Scanner</h3>
<p>Secure Educational Demo Version</p>
<p>Live network scanning is disabled.</p>
<p>Sample demonstration:</p>
<p>Port 80 — HTTP (Demo)</p>
<p>Port 443 — HTTPS (Demo)</p>
<p>Port 22 — SSH (Demo)</p>
<button onclick="alert('Demo only. No real scanning performed.')">
Run Demo
</button>
</div>
</body>
</html>
"""

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(HTML.encode())

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    print("PortScope Demo Started")
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
