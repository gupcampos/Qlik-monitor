"""Testa o limite de tempo do download de logs (servidor lento, mudo, cancelamento, pasta travada).

Uso:  python tests/test_python_timeout.py   (precisa do openssl no PATH para o certificado de teste)
"""
import ssl, time, threading, json, os, tempfile, importlib.util, sys, subprocess
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from importlib.machinery import SourceFileLoader
os.environ["APPDATA"]=tempfile.mkdtemp()
PYW=os.path.join(os.path.dirname(os.path.abspath(__file__)),"..","python","qlik_monitor.pyw"); spec=importlib.util.spec_from_loader("qm",SourceFileLoader("qm",PYW)); qm=importlib.util.module_from_spec(spec); spec.loader.exec_module(qm)
class H(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*a): pass
    def do_GET(self):
        if "/scriptlog" in self.path and "/download/" not in self.path:
            b=b'{"value":"tok"}'; self.send_response(200); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b); return
        if "/download/" in self.path:  # manda 1 byte por segundo, para sempre
            self.send_response(200); self.send_header("Content-Length","999999999"); self.end_headers()
            try:
                while True: self.wfile.write(b"x"); self.wfile.flush(); time.sleep(1)
            except Exception: return
        if "/travado" in self.path:  # nunca responde
            time.sleep(600)
TMP=tempfile.mkdtemp(); CERT=os.path.join(TMP,"c.pem"); KEY=os.path.join(TMP,"k.pem")
subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",KEY,"-out",CERT,"-days","1","-subj","/CN=localhost"],check=True,capture_output=True)
srv=ThreadingHTTPServer(("127.0.0.1",0),H); ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(CERT,KEY)
srv.socket=ctx.wrap_socket(srv.socket,server_side=True); srv.daemon_threads=True
threading.Thread(target=srv.serve_forever,daemon=True).start()
host="127.0.0.1:%d"%srv.server_address[1]
q=qm.Qlik(host,"u","p")
t={"id":"t1","_tipo":"reload","operational":{"lastExecutionResult":{"fileReferenceID":"f1"}}}
t0=time.time()
try: q.script_log(t,5); print("FALHOU: não cortou")
except qm.TempoEsgotado as e: print("corte por tempo em %.1fs: %s"%(time.time()-t0,e))
# servidor que não responde nada (token travado)
q2=qm.Qlik(host,"u","p"); q2.url=lambda p: "https://"+host+"/travado"
t0=time.time()
try: q2.script_log(t,4); print("FALHOU")
except qm.TempoEsgotado as e: print("servidor mudo cortado em %.1fs: %s"%(time.time()-t0,e))
# cancelamento
q3=qm.Qlik(host,"u","p"); ev=threading.Event(); q3.cancelado=ev.is_set
threading.Timer(2,ev.set).start(); t0=time.time()
try: q3.script_log(t,60); print("FALHOU")
except qm.Cancelado as e: print("cancelado em %.1fs"%(time.time()-t0))
# arquivo em pasta travada: simula com leitura lenta
import builtins
orig=builtins.open
def lento(*a,**k):
    if a and str(a[0]).endswith("lento.log"): time.sleep(30)
    return orig(*a,**k)
LENTO=os.path.join(TMP,"lento.log"); open(LENTO,"w").write("x")
builtins.open=lento; t0=time.time()
r=qm.ler_arquivo_com_prazo(LENTO,3); builtins.open=orig
print("pasta lenta: desistiu em %.1fs (resultado %r)"%(time.time()-t0,r))
# config: timeout salvo e preservado
os.makedirs(qm.pasta_config(),exist_ok=True)
qm.salvar_config({"servidor":"x","pasta":tempfile.mkdtemp(),"timeoutLog":45,"filtro":{"tags":["A"]}})
qm.salvar_config({"servidor":"x","pasta":tempfile.mkdtemp(),"filtro":{"tags":["B"]}})
print("timeout preservado:",qm.carregar_config()["timeoutLog"], "| limites:",qm.timeout_valido(3),qm.timeout_valido(5000),qm.timeout_valido("abc"))
