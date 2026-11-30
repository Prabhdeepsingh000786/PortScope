#!/usr/bin/env python3
"""Dependency-free local TCP port scanner web app. Python standard library only."""
import ipaddress
import json
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

HOST = "127.0.0.1"
PORT = 8000
MAX_PORTS = 65535
TIMEOUT = 0.45
DATA_DIR = Path(__file__).with_name("reports")
DATA_DIR.mkdir(exist_ok=True)

state_lock = threading.Lock()
scans = {}

PAGE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PortScope — Network Scanner</title><style>
:root{color-scheme:dark;--bg:#080e1a;--panel:#101a2b;--panel2:#0c1524;--line:#24334a;--muted:#91a2bb;--text:#edf4ff;--blue:#69a9ff;--cyan:#55d5e8;--green:#37d6a0;--amber:#f6bd60;--red:#ff7777}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 78% -10%,#1b3b65 0,transparent 34%),radial-gradient(ellipse at 0 30%,#142747 0,transparent 28%),var(--bg);color:var(--text);font:14px/1.5 Inter,"Segoe UI",Arial,sans-serif;min-height:100vh}
button,input{font:inherit}button{cursor:pointer}.app{max-width:1380px;margin:auto;padding:30px 34px 24px}.header{display:flex;align-items:center;justify-content:space-between;gap:20px;margin-bottom:28px}.brand{display:flex;align-items:center;gap:13px}.brandmark{width:46px;height:46px;border-radius:14px;background:linear-gradient(145deg,#3678c7,#21416e);display:grid;place-items:center;box-shadow:0 8px 28px #2563eb35}.brandmark svg{width:25px;height:25px}.brand h1{font-size:20px;letter-spacing:.2px;margin:0;font-weight:750}.brand p{margin:2px 0 0;color:var(--muted);font-size:12px}.header-right{display:flex;align-items:center;gap:10px}.local-tag{display:flex;align-items:center;gap:8px;border:1px solid var(--line);border-radius:30px;padding:8px 12px;color:#b9c8dc;background:#101b2b;font-size:12px}.dot{width:7px;height:7px;border-radius:50%;background:var(--green);box-shadow:0 0 10px #37d6a0}
.layout{display:grid;grid-template-columns:minmax(0,1.65fr) minmax(280px,.8fr);gap:18px;align-items:start}.maincol,.sidecol{min-width:0}.panel{background:linear-gradient(160deg,#121f33f5,#0e1829f5);border:1px solid var(--line);border-radius:17px;padding:21px;box-shadow:0 18px 55px #0002}.panel+.panel{margin-top:17px}.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:17px}.panel h2{font-size:15px;margin:0;font-weight:700}.eyebrow{font-size:10px;letter-spacing:1.4px;text-transform:uppercase;color:#8296b2;font-weight:750;margin-bottom:5px}.sub{font-size:12px;color:var(--muted);margin:5px 0 0}.form-grid{display:grid;grid-template-columns:minmax(0,1.6fr) 1fr 1fr;gap:12px}.field label{display:block;font-size:11px;color:#aebdd1;margin:0 0 7px;font-weight:650}.field input{width:100%;height:43px;border:1px solid #30435f;background:#091321;color:#f4f8ff;border-radius:9px;padding:0 12px;outline:none;transition:.2s}.field input:focus{border-color:var(--blue);box-shadow:0 0 0 3px #69a9ff1c}.presets{display:flex;flex-wrap:wrap;gap:7px;margin-top:14px}.preset{background:#14243a;border:1px solid #2b405e;color:#b7c9e2;padding:7px 11px;border-radius:8px;font-size:11px}.preset:hover,.preset.active{background:#1b3c63;border-color:#4e8bd0;color:#fff}.actions{display:flex;align-items:center;gap:12px;margin-top:18px}.primary{border:0;border-radius:9px;padding:11px 18px;background:linear-gradient(110deg,#75b5ff,#55d5e8);color:#071426;font-weight:800;box-shadow:0 7px 20px #4b9be52b}.primary:hover{filter:brightness(1.08)}.primary:disabled{opacity:.55;cursor:wait}.hint{font-size:11px;color:#8295ae;line-height:1.5}.safety{display:flex;gap:8px;align-items:flex-start;padding:11px 12px;margin-top:16px;border:1px solid #51432c;background:#2a241a80;border-radius:9px;color:#d6bd91;font-size:11px}.safety svg{width:15px;min-width:15px;margin-top:1px}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:11px}.stat{padding:15px;border-radius:12px;background:#0a1423;border:1px solid #22334b;min-width:0}.stat-top{display:flex;align-items:center;justify-content:space-between;color:#9eafc5;font-size:11px}.stat-icon{width:27px;height:27px;border-radius:8px;background:#1b3454;display:grid;place-items:center;color:#8fc2ff;font-size:13px}.stat strong{display:block;font-size:25px;line-height:1.2;margin-top:9px;letter-spacing:-.6px}.stat small{font-size:10px;color:#8294ad}.progress-panel[hidden]{display:none}.progress-line{height:7px;background:#23334a;border-radius:9px;overflow:hidden;margin:15px 0 9px}.fill{height:100%;width:0;background:linear-gradient(90deg,#5f9fff,#4ed8c0);border-radius:9px;transition:width .25s}.progress-meta{display:flex;justify-content:space-between;color:#a4b4c9;font-size:11px}.pill{font-size:10px;padding:5px 9px;border-radius:30px;background:#183352;color:#9dc8ff;text-transform:uppercase;letter-spacing:.6px}.pill.complete{background:#123c32;color:#70e5bb}.pill.error{background:#492629;color:#ff9b9b}
.results-panel{margin-top:17px}.results-tools{display:flex;gap:8px;align-items:center}.search{height:34px;width:170px;max-width:45vw;border:1px solid #2a3c55;background:#0a1422;color:white;border-radius:8px;padding:0 10px;font-size:11px;outline:none}.download{font-size:11px;color:#9cc6ff;text-decoration:none;border:1px solid #29466a;padding:8px 10px;border-radius:8px}.download:hover{background:#183352}.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;margin-top:8px;min-width:430px}th{text-align:left;padding:11px 10px;color:#8295ae;font-size:10px;letter-spacing:.9px;font-weight:700;border-bottom:1px solid #293950}td{padding:12px 10px;border-bottom:1px solid #1f2e43;color:#dce7f5;font-size:12px}tbody tr:hover{background:#ffffff06}.portnum{font-weight:750;color:#a9d0ff}.openstate{color:var(--green);font-weight:750}.service{color:#aabbd0}.empty{padding:35px 12px;text-align:center;color:#7f91aa;font-size:12px}.empty-icon{font-size:25px;margin-bottom:7px;opacity:.8}.sidecol .panel{margin-top:0}.sidecol .panel+.panel{margin-top:17px}.quick{display:grid;gap:10px}.quickrow{display:flex;justify-content:space-between;gap:10px;align-items:center;padding:11px 12px;background:#0a1423;border:1px solid #23344c;border-radius:10px}.quickrow b{font-size:12px}.quickrow span{font-size:10px;color:#8497b1}.quickrow button{border:1px solid #365274;background:#152b46;color:#a9cefa;border-radius:7px;padding:6px 9px;font-size:10px}.feature-list{display:grid;gap:12px}.feature{display:flex;gap:10px;align-items:flex-start}.feature-ico{width:29px;height:29px;display:grid;place-items:center;border-radius:8px;background:#1a3452;color:#8fc2ff;flex:none}.feature b{font-size:11px;display:block}.feature p{font-size:10px;color:#8799b2;margin:2px 0 0}.footer{text-align:center;color:#647791;font-size:10px;margin:22px 0 0}.hidden{display:none!important}
@media(max-width:900px){.layout{grid-template-columns:1fr}.sidecol{display:grid;grid-template-columns:1fr 1fr;gap:14px}.sidecol .panel+.panel{margin-top:0}}@media(max-width:650px){.app{padding:20px 14px}.header{align-items:flex-start}.local-tag{display:none}.form-grid{grid-template-columns:1fr 1fr}.field:first-child{grid-column:1/-1}.stats{gap:7px}.stat{padding:11px}.stat strong{font-size:21px}.panel{padding:16px}.sidecol{grid-template-columns:1fr}.results-tools{flex-wrap:wrap}.search{width:100%;max-width:none}.panel-head{align-items:flex-start}}
</style></head><body><main class="app">
<header class="header"><div class="brand"><div class="brandmark"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 7h6m4 0h6M7 4v6m10-6v6M4 17h6m4 0h6M7 14v6m10-6v6"/><circle cx="7" cy="7" r="2"/><circle cx="17" cy="17" r="2"/><path d="m9 9 6 6"/></svg></div><div><h1>PortScope</h1><p>Local network visibility · TCP port scanner</p></div></div><div class="header-right"><div class="local-tag"><span class="dot"></span> Running locally on this device</div></div></header>
<div class="layout"><div class="maincol">
<section class="panel"><div class="eyebrow">Scanner workspace</div><div class="panel-head"><div><h2>Configure a scan</h2><p class="sub">Choose a target and the TCP port range to inspect.</p></div><span class="pill">TCP · IPv4</span></div>
<form id="scanForm"><div class="form-grid"><div class="field"><label for="target">TARGET IPv4</label><input id="target" value="127.0.0.1" required placeholder="192.168.1.10"></div><div class="field"><label for="start">START PORT</label><input id="start" type="number" min="1" max="65535" value="1" required></div><div class="field"><label for="end">END PORT</label><input id="end" type="number" min="1" max="65535" value="1024" required></div></div>
<div class="presets"><button class="preset active" type="button" data-start="1" data-end="1024">Common · 1–1024</button><button class="preset" type="button" data-start="1" data-end="10000">Extended · 1–10000</button><button class="preset" type="button" data-start="1" data-end="65535">All ports · 1–65535</button></div>
<div class="actions"><button class="primary" id="startBtn" type="submit">▶ &nbsp;Start scan</button><span class="hint">Large ranges can take longer to complete.</span></div>
<div class="safety"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3 20 6v5c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6l8-3Z"/><path d="m9 12 2 2 4-4"/></svg><span>Safety restriction: private or loopback IPv4 targets only. Scan only devices and networks you own or have explicit permission to test.</span></div></form></section>
<section class="panel progress-panel" id="progressPanel" hidden><div class="panel-head"><div><div class="eyebrow">Live activity</div><h2 id="scanTitle">Scan progress</h2></div><span class="pill" id="scanState">Running</span></div><div class="progress-line"><div class="fill" id="fill"></div></div><div class="progress-meta"><span id="progressText">Preparing scan…</span><b id="percent">0%</b></div></section>
<section class="panel"><div class="eyebrow">Live overview</div><div class="stats"><div class="stat"><div class="stat-top">Ports checked <span class="stat-icon">⌕</span></div><strong id="checked">0</strong><small>Completed checks</small></div><div class="stat"><div class="stat-top">Open ports <span class="stat-icon">◉</span></div><strong id="openCount">0</strong><small>Listening services found</small></div><div class="stat"><div class="stat-top">Elapsed time <span class="stat-icon">◷</span></div><strong id="elapsed">—</strong><small>Current scan duration</small></div></div></section>
<section class="panel results-panel"><div class="panel-head"><div><div class="eyebrow">Discovery output</div><h2>Open ports</h2></div><div class="results-tools"><input id="filter" class="search" placeholder="Filter port or service…" aria-label="Filter results"><a class="download hidden" id="download" href="#">↓ JSON report</a></div></div><div id="results" class="empty"><div class="empty-icon">⌁</div>No results yet. Configure a target and start your first scan.</div></section>
</div><aside class="sidecol"><section class="panel"><div class="eyebrow">Quick selection</div><div class="panel-head"><h2>Popular port groups</h2></div><div class="quick"><div class="quickrow"><div><b>Web services</b><br><span>HTTP, HTTPS, proxies</span></div><button type="button" data-start="80" data-end="8443">Use range</button></div><div class="quickrow"><div><b>Remote access</b><br><span>SSH, Telnet, RDP, VNC</span></div><button type="button" data-start="22" data-end="5900">Use range</button></div><div class="quickrow"><div><b>Databases</b><br><span>SQL and common DB ports</span></div><button type="button" data-start="1433" data-end="6379">Use range</button></div><div class="quickrow"><div><b>Mail services</b><br><span>SMTP, POP3, IMAP</span></div><button type="button" data-start="25" data-end="995">Use range</button></div></div><p class="sub">Quick ranges include ports between the displayed endpoints.</p></section>
<section class="panel"><div class="eyebrow">About this tool</div><h2 style="margin-bottom:15px">Built for quick checks</h2><div class="feature-list"><div class="feature"><div class="feature-ico">⚡</div><div><b>Concurrent TCP checks</b><p>Checks multiple ports in parallel to reduce scan time.</p></div></div><div class="feature"><div class="feature-ico">▤</div><div><b>Exportable reports</b><p>Download scan details as a JSON report.</p></div></div><div class="feature"><div class="feature-ico">⌂</div><div><b>Local and private</b><p>The dashboard runs on your computer without third-party packages.</p></div></div></div></section></aside></div>
<div class="footer">PortScope · Standard-library Python scanner · Results are saved locally in the reports folder</div></main>
<script>
let activeId=null,pollTimer=null,lastPorts=[];
const $=id=>document.getElementById(id);
document.querySelectorAll('[data-start]').forEach(btn=>btn.addEventListener('click',()=>{$('start').value=btn.dataset.start;$('end').value=btn.dataset.end;document.querySelectorAll('.preset').forEach(p=>p.classList.toggle('active',p===btn));}));
$('scanForm').addEventListener('submit',async e=>{e.preventDefault();if(activeId)return;$('startBtn').disabled=true;$('startBtn').textContent='Starting…';$('progressPanel').hidden=false;$('results').className='empty';$('results').textContent='Starting scan…';$('download').classList.add('hidden');$('filter').value='';
try{const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:$('target').value.trim(),start:Number($('start').value),end:Number($('end').value)})});const d=await r.json();if(!r.ok)throw new Error(d.error||'Could not start scan');activeId=d.id;$('scanTitle').textContent='Scanning '+d.target+' · '+$('start').value+'–'+$('end').value;poll();}catch(err){$('results').textContent=err.message;$('startBtn').disabled=false;$('startBtn').textContent='▶  Start scan';}});
async function poll(){if(!activeId)return;try{const r=await fetch('/api/scan/'+activeId);const d=await r.json();if(!r.ok)throw new Error(d.error||'Scan status unavailable');$('scanState').textContent=d.status;$('scanState').className='pill '+(d.status==='complete'?'complete':d.status==='error'?'error':'');$('fill').style.width=d.progress+'%';$('percent').textContent=d.progress+'%';$('progressText').textContent=d.checked.toLocaleString()+' / '+d.total.toLocaleString()+' ports checked';$('checked').textContent=d.checked.toLocaleString();$('openCount').textContent=d.open_ports.length;$('elapsed').textContent=d.elapsed.toFixed(1)+'s';lastPorts=d.open_ports;render();
if(d.status==='complete'||d.status==='error'){$('startBtn').disabled=false;$('startBtn').textContent='▶  Scan again';$('download').href='/api/report/'+activeId;$('download').classList.remove('hidden');if(d.error){$('progressText').textContent=d.error;}$('scanState').textContent=d.status==='complete'?'Completed':'Error';activeId=null;return;}}
catch(err){$('results').className='empty';$('results').textContent=err.message;$('startBtn').disabled=false;$('startBtn').textContent='▶  Start scan';activeId=null;return;}pollTimer=setTimeout(poll,450);}
function render(){const q=$('filter').value.trim().toLowerCase();const ports=lastPorts.filter(p=>String(p.port).includes(q)||p.service.toLowerCase().includes(q));if(!ports.length){$('results').className='empty';$('results').innerHTML=lastPorts.length?'No ports match your filter.':'<div class="empty-icon">⌁</div>No open ports found so far.';return;}$('results').className='table-wrap';$('results').innerHTML='<table><thead><tr><th>PORT</th><th>STATE</th><th>SERVICE</th></tr></thead><tbody>'+ports.map(p=>`<tr><td class="portnum">${p.port}/tcp</td><td class="openstate">● OPEN</td><td class="service">${escapeHTML(p.service)}</td></tr>`).join('')+'</tbody></table>';}
function escapeHTML(v){return String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
$('filter').addEventListener('input',render);
</script></body></html>'''

COMMON = {20:"ftp-data",21:"ftp",22:"ssh",23:"telnet",25:"smtp",53:"dns",80:"http",110:"pop3",111:"rpcbind",135:"msrpc",139:"netbios-ssn",143:"imap",443:"https",445:"microsoft-ds",993:"imaps",995:"pop3s",1433:"ms-sql-s",1521:"oracle",3306:"mysql",3389:"ms-wbt-server",5432:"postgresql",5900:"vnc",6379:"redis",8080:"http-proxy",8443:"https-alt"}

def scan_worker(scan_id, target, ports):
    started = time.monotonic()
    try:
        with ThreadPoolExecutor(max_workers=100) as pool:
            futures = {pool.submit(check_port, target, p): p for p in ports}
            for future in as_completed(futures):
                port = futures[future]
                try:
                    is_open = future.result()
                except Exception:
                    is_open = False
                with state_lock:
                    item = scans[scan_id]
                    item["checked"] += 1
                    if is_open:
                        item["open_ports"].append({"port": port, "service": COMMON.get(port, "unknown")})
                        item["open_ports"].sort(key=lambda x: x["port"])
                    item["elapsed"] = time.monotonic() - started
                    item["progress"] = int(item["checked"] * 100 / item["total"])
        with state_lock:
            item = scans[scan_id]
            item["status"] = "complete"
            item["elapsed"] = time.monotonic() - started
            item["progress"] = 100
            save_report(item)
    except Exception as exc:
        with state_lock:
            scans[scan_id]["status"] = "error"
            scans[scan_id]["error"] = str(exc)
            scans[scan_id]["elapsed"] = time.monotonic() - started
            save_report(scans[scan_id])

def check_port(target, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(TIMEOUT)
        return sock.connect_ex((target, port)) == 0

def save_report(item):
    path = DATA_DIR / (item["id"] + ".json")
    path.write_text(json.dumps(item, indent=2), encoding="utf-8")

def snapshot(item):
    return {k: v for k, v in item.items() if k != "error" or item.get("status") == "error"}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print("[%s] %s" % (self.log_date_time_string(), fmt % args))
    def send_json(self, code, data):
        raw = json.dumps(data).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json; charset=utf-8"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            raw = PAGE.encode(); self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw); return
        parts = path.strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["api", "scan"]:
            with state_lock: item = scans.get(parts[2])
            if not item: self.send_json(404, {"error":"Scan not found"})
            else: self.send_json(200, snapshot(item))
            return
        if len(parts) == 3 and parts[:2] == ["api", "report"]:
            report = DATA_DIR / (parts[2] + ".json")
            if not report.is_file(): self.send_json(404, {"error":"Report not found"}); return
            raw = report.read_bytes(); self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Disposition", 'attachment; filename="scan-report.json"'); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw); return
        self.send_json(404, {"error":"Not found"})
    def do_POST(self):
        if urlparse(self.path).path != "/api/scan": self.send_json(404, {"error":"Not found"}); return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 2 or length > 4096: raise ValueError("Invalid request size")
            body = json.loads(self.rfile.read(length))
            address = ipaddress.ip_address(str(body.get("target", "")).strip())
            if address.version != 4: raise ValueError("Only IPv4 addresses are supported")
            if not (address.is_private or address.is_loopback): raise ValueError("For safety, only private or loopback IPv4 addresses are allowed")
            start, end = int(body.get("start", 1)), int(body.get("end", 1024))
            if start < 1 or end > 65535 or end < start: raise ValueError("Ports must be between 1 and 65535, and end must be >= start")
            if end - start + 1 > MAX_PORTS: raise ValueError("Maximum 65,535 ports per scan")
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)}); return
        scan_id = uuid.uuid4().hex[:12]
        item = {"id":scan_id,"target":str(address),"start_port":start,"end_port":end,"status":"running","created_at":datetime.now(timezone.utc).isoformat(),"total":end-start+1,"checked":0,"progress":0,"open_ports":[],"elapsed":0.0}
        with state_lock: scans[scan_id] = item
        threading.Thread(target=scan_worker,args=(scan_id,str(address),range(start,end+1)),daemon=True).start()
        self.send_json(202, {"id":scan_id,"target":str(address)})

if __name__ == "__main__":
    print("Local Port Scanner is running")
    print(f"Open http://{HOST}:{PORT} in your browser")
    print("Press Ctrl+C to stop. Scan only systems you own or are authorized to test.")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
