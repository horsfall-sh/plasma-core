# Deterministic 768-d bag-of-words embedder (Ollama /api/embed shape) for local e2e.
import json, hashlib, math, re
from http.server import BaseHTTPRequestHandler, HTTPServer
def emb(t):
    v=[0.0]*768
    for w in re.findall(r'[a-z0-9]+', t.lower()):
        h=int(hashlib.md5(w.encode()).hexdigest(),16); v[h%768]+=1.0
    n=math.sqrt(sum(x*x for x in v)) or 1.0
    return [x/n for x in v]
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.headers.get('content-length'):
            raw=self.rfile.read(int(self.headers['content-length']))
        else:
            raw=b''
            while True:
                n=int(self.rfile.readline().strip(),16)
                if n==0: self.rfile.readline(); break
                raw+=self.rfile.read(n); self.rfile.readline()
        d=json.loads(raw)
        b=json.dumps({"embeddings":[emb(d["input"])]}).encode()
        self.send_response(200); self.send_header('content-type','application/json'); self.send_header('content-length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self,*a): pass
HTTPServer(('127.0.0.1',11434),H).serve_forever()
