"""Local-only web app using Python's standard library HTTP server."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
import json, webbrowser
from .registry import public_tools, run_tool

HOST, PORT = "127.0.0.1", 8765

PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Unfair OSINT</title><style>
:root{color-scheme:dark;--bg:#0b1020;--panel:#131b2e;--line:#27344d;--muted:#9aa9c2;--cyan:#69d7f5}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 15% 0%,#172b43 0,#0b1020 45%);color:#edf4ff;font:15px system-ui,Segoe UI,sans-serif}
header{padding:24px max(22px,calc((100% - 1180px)/2));border-bottom:1px solid var(--line);background:#0c1424dd;position:sticky;top:0;backdrop-filter:blur(12px);z-index:2}
.brand{display:flex;align-items:center;gap:12px;font-weight:800;letter-spacing:1.5px}.mark{color:var(--cyan);font-size:25px}header p{color:var(--muted);margin:5px 0 0}
main{max-width:1180px;margin:28px auto;padding:0 20px;display:grid;grid-template-columns:280px 1fr;gap:20px}
.panel{background:#121b2d;border:1px solid var(--line);border-radius:16px;padding:18px;box-shadow:0 12px 40px #0003}
h1{font-size:26px;margin:0 0 8px}h2{font-size:16px;margin:0 0 14px}.muted{color:var(--muted)}input,textarea,select{width:100%;background:#0b1323;border:1px solid #34435e;border-radius:9px;padding:12px;color:#eef6ff;font:inherit}
textarea{min-height:150px;resize:vertical}.tools{max-height:65vh;overflow:auto}.tool{width:100%;text-align:left;background:transparent;border:0;border-radius:8px;color:#dce8fa;padding:10px;cursor:pointer}.tool:hover,.tool.active{background:#20334d}.tool small{display:block;color:#91a5c3;margin-top:3px}
button.action{background:var(--cyan);color:#07121d;border:0;border-radius:9px;padding:11px 16px;font-weight:800;cursor:pointer;margin-top:12px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#080e19;border:1px solid var(--line);border-radius:10px;padding:14px;min-height:120px;color:#cde8f4}
.badge{display:inline-block;border:1px solid #34506a;border-radius:20px;padding:3px 8px;color:var(--cyan);font-size:12px;margin:4px 4px 4px 0}
.notice{border-left:3px solid var(--cyan);padding:10px 12px;background:#17283b;color:#b9c9dc;border-radius:5px;margin:14px 0}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.stat{padding:12px;background:#0d1728;border:1px solid var(--line);border-radius:10px}
@media(max-width:800px){main{grid-template-columns:1fr}.tools{max-height:300px}.grid{grid-template-columns:1fr}}
</style></head><body>
<header><div class="brand"><span class="mark">◈</span> UNFAIR OSINT <span class="badge">OPEN SOURCE</span></div><p>Public-source research · defensive analysis · local-first</p></header>
<main><aside class="panel"><h2>TOOL DIRECTORY <span class="muted" id="count"></span></h2><input id="search" placeholder="Search tools..." autocomplete="off"><div id="toolList" class="tools"></div></aside>
<section class="panel"><h1 id="toolName">Select a tool</h1><div id="toolMeta" class="muted">Choose a utility from the directory.</div>
<div class="notice">Use only public information and systems you own or are authorized to research. Network tools make one bounded request; no crawling, scanning, or exploitation.</div>
<label id="inputLabel" for="input">Input</label><textarea id="input" placeholder="Enter the value to analyze..."></textarea>
<div class="grid" style="margin-top:12px"><div class="stat"><span class="muted">TOOLS</span><div id="toolCount">50</div></div><div class="stat"><span class="muted">EXECUTION</span><div>Local on your computer</div></div></div>
<button class="action" id="run">RUN TOOL</button> <button class="action" id="copy" style="background:#283a55;color:#e8f4ff">COPY RESULT</button> <button class="action" id="download" style="background:#283a55;color:#e8f4ff">EXPORT JSON</button>
<h2 style="margin-top:24px">RESULT</h2><pre id="result">Your result will appear here.</pre></section></main>
<script>
let tools=[],selected=null,lastResult=null;
const $=id=>document.getElementById(id);
function render(items){$('toolList').innerHTML='';for(const t of items){const b=document.createElement('button');b.className='tool'+(selected&&selected.id===t.id?' active':'');b.innerHTML=`<strong>${t.name}</strong><small>${t.category} · ${t.mode}</small>`;b.onclick=()=>choose(t);$('toolList').appendChild(b)}}
function choose(t){selected=t;$('toolName').textContent=t.name;$('toolMeta').textContent=t.description;$('inputLabel').textContent=t.input_label+' input';$('input').value='';$('result').textContent='Ready.';render(filtered())}
function filtered(){const q=$('search').value.toLowerCase();return tools.filter(t=>(t.name+' '+t.category+' '+t.mode).toLowerCase().includes(q))}
$('search').oninput=()=>render(filtered());
$('run').onclick=async()=>{if(!selected){$('result').textContent='Select a tool first.';return} $('result').textContent='Working...';try{const r=await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({tool_id:selected.id,value:$('input').value})});const data=await r.json();if(!r.ok)throw new Error(data.error||'Request failed');lastResult=data;$('result').textContent=JSON.stringify(data,null,2)}catch(e){$('result').textContent='Error: '+e.message}};
$('copy').onclick=()=>{if(lastResult)navigator.clipboard.writeText(JSON.stringify(lastResult,null,2))};
$('download').onclick=()=>{if(!lastResult)return;const a=document.createElement('a');const blob=new Blob([JSON.stringify(lastResult,null,2)],{type:'application/json'});a.href=URL.createObjectURL(blob);a.download='unfair-osint-result.json';a.click();URL.revokeObjectURL(a.href)};
fetch('/api/tools').then(r=>r.json()).then(data=>{tools=data;$('count').textContent='('+tools.length+')';$('toolCount').textContent=tools.length;render(tools)});
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, payload, content_type="application/json; charset=utf-8"):
        body = payload.encode() if isinstance(payload, str) else json.dumps(payload, indent=2).encode()
        self.send_response(code); self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body))); self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Cache-Control","no-store"); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        path=urlparse(self.path).path
        if path=="/": self._send(200,PAGE,"text/html; charset=utf-8")
        elif path=="/api/tools": self._send(200,public_tools())
        else: self._send(404,{"error":"Not found"})
    def do_POST(self):
        if urlparse(self.path).path!="/api/run": self._send(404,{"error":"Not found"}); return
        try:
            length=int(self.headers.get("Content-Length","0"))
            if length>100_000: raise ValueError("Request too large.")
            data=json.loads(self.rfile.read(length))
            result=run_tool(data.get("tool_id",""),data.get("value",""))
            self._send(200,result)
        except Exception as exc: self._send(400,{"error":str(exc)})
    def log_message(self, fmt, *args):
        # No request-body logging; only basic local server access messages are suppressed.
        return

def serve(open_browser=True):
    server=ThreadingHTTPServer((HOST,PORT),Handler)
    if open_browser: webbrowser.open(f"http://{HOST}:{PORT}")
    print(f"Unfair OSINT is running at http://{HOST}:{PORT}")
    print("Local-only server. Press Ctrl+C to stop.")
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
