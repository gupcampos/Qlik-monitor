"""Testes de integração da versão Python contra o Qlik simulado (escrito em Go).

Antes, em dois terminais, suba o Qlik simulado:
  cd legado/go-exe && FAKE_SERVE=forms go test -run TestFakeServe .
  cd legado/go-exe && FAKE_SERVE=windows go test -run TestFakeServe .
Depois:  python tests/test_python_integracao.py
"""
import importlib.util, os, sys, json, tempfile, binascii
os.environ["APPDATA"]=tempfile.mkdtemp()
from importlib.machinery import SourceFileLoader; PYW=os.path.join(os.path.dirname(os.path.abspath(__file__)),"..","python","qlik_monitor.pyw"); spec=importlib.util.spec_from_loader("qm",SourceFileLoader("qm",PYW)); qm=importlib.util.module_from_spec(spec); spec.loader.exec_module(qm)
# md4 / NTLM vetores
assert qm.md4(b"").hex()=="31d6cfe0d16ae931b73c59d7e0c089c0"
assert qm.md4(b"abc").hex()=="a448017aaf21d8525fc10ae87aa6729d"
assert qm.md4(b"1234567890"*8).hex()=="e33b4ddc9c38f2199c3e7b164fcc0536"
nt=qm.ntowfv2("User","Password","Domain"); assert nt.hex()=="0c868a403bfd7a93a3001ef22ef02e3f"
ti=binascii.unhexlify("02000c0044006f006d00610069006e0001000c0053006500720076006500720000000000")
assert qm.nt_proof(nt,binascii.unhexlify("0123456789abcdef"),qm.ntv2_temp(b"\0"*8,b"\xaa"*8,ti)).hex()=="68cd0ab851e51c96aabc927bebef6a1c"
U="EMPRESA\\joao"; P="S3nha!"
for modo,want in (("forms","tela de login"),("windows","login do Windows")):
    host=open("/tmp/fake-"+modo).read().replace("https://","")
    q=qm.Qlik(host,U,P); got=q.login(); assert got==want,(modo,got)
    bad=qm.Qlik(host,U,"x")
    try: bad.login(); raise SystemExit("senha errada passou "+modo)
    except qm.Erro as e: pass
host=open("/tmp/fake-forms").read().replace("https://","")
q=qm.Qlik(host,U,P); q.login()
casos=[({"tags":["diario"]},"t1,t2,t3,t4"),({},"t1,t2,t3,t5,t4"),({"tags":["Diario","Dev"],"tagsTodas":True},""),
 ({"nome":"reload","nomeModo":"comeca","excluir":"rh, antigo"},"t1,t2"),({"nome":"^reload (v|e)","nomeModo":"regex"},"t1,t2"),
 ({"stream":"comer"},"t1"),({"dono":"ana"},"t2"),({"habilitada":"nao"},"t5"),({"status":["sucesso"]},"t3,t4"),
 ({"props":[{"nome":"criticidade","valor":"alta"}]},"t1"),({"modificadaPor":"maria"},"t1"),
 ({"tipos":["reload","external","usersync"],"tags":["Diario"]},"t1,t2,t3,t4,e1"),({"modo":"selecao","ids":["t5","e1"]},"t5,e1")]
for f,want in casos:
    ff=qm.filtro_padrao(); ff.update(f)
    got=",".join(t["id"] for t in q.selecionar(ff)); assert got==want,(f,got,want)
cat,raw=q.catalogo(); assert len(cat["tags"])==2 and len(cat["props"])==1 and len(cat["tasks"])==6, cat
# verificação completa com config antiga (só tag) -> compatibilidade
pasta=tempfile.mkdtemp()
os.makedirs(qm.pasta_config(),exist_ok=True)
json.dump({"servidor":host,"tag":"Diario","pasta":pasta},open(os.path.join(qm.pasta_config(),"config.json"),"w"))
cfg=qm.carregar_config(); assert cfg["filtro"]["tags"]==["Diario"]
dia=qm.verificar(cfg,{"user":U,"pass":P})
assert len(dia["tasks"])==4 and qm.problemas(dia)==3
t1=[t for t in dia["tasks"] if t["id"]=="t1"][0]; t2=[t for t in dia["tasks"] if t["id"]=="t2"][0]
assert t1["log"]["available"] and "Cannot open file" in t1["log"]["text"] and t1["diagnostico"]["categoria"]=="Arquivo de origem"
assert not t2["log"]["available"] and "Não foi possível baixar o log" in t2["log"]["error"] and t2["diagnostico"]["categoria"]=="Conexão / consulta ao banco"
rel=open(os.path.join(pasta,"relatorio-%s.html"%dia["date"]),encoding="utf-8").read()
for s in ["Log indisponível","Arquivo de origem","3 de 4 tasks precisam","Não rodou hoje"]: assert s in rel, s

# anexar manual
d,dia2=qm.anexar(cfg,dia["date"],"t2",b"\xff\xfe"+"Error: ORA-01017: invalid username/password\r\n".encode("utf-16-le"))
assert d["categoria"]=="Credencial do banco" and [t for t in dia2["tasks"] if t["id"]=="t2"][0]["log"]["source"]=="anexado manualmente"
d,_=qm.anexar(cfg,"", "", b"Field not found - <Cliente>"); assert d["categoria"]=="Campo inexistente"
# compat: credencial e config salvas
qm.salvar_cred({"user":U,"pass":P}); assert qm.carregar_cred()["user"]==U

# rodar novamente, por HTTP de verdade: task que deu certo (t3) e task que falha de novo (t1)
import time as _t
t=qm.reexecutar_task(cfg,{"user":U,"pass":P},"t3","Recarga",lambda m:None,intervalo=0.5)
assert t["statusCode"]==7 and t["ranToday"], t
d3=[x for x in qm.carregar_dia(cfg,dia["date"])["tasks"] if x["id"]=="t3"][0]; assert d3["reexecucoes"]==1 and d3["reexecutadaEm"]
t=qm.reexecutar_task(cfg,{"user":U,"pass":P},"t1","Recarga",lambda m:None,intervalo=0.5)
assert t["statusCode"]==8 and t["log"]["available"] and t["diagnostico"]["categoria"]=="Arquivo de origem", t
try: qm.reexecutar_task(cfg,{"user":U,"pass":P},"proibida","Recarga",lambda m:None,intervalo=0.1); raise SystemExit("403 passou")
except qm.Erro as e: assert "encontrou" in str(e) or "permissão" in str(e), e
# pela tela (rotas do app, numa thread, como o botão faz)
app=qm.App(cfg)
app.r_reexecutar({"id":"t2","nome":"Reload Estoque","tipo":"Recarga"},{})
try: app.r_reexecutar({"id":"t2","nome":"Reload Estoque"},{}); raise SystemExit("deixou rodar duas vezes")
except qm.Erro as e: assert "já está rodando" in str(e)
fim=_t.time()+30
while app.r_reexecucoes(None,{})["t2"]["estado"]=="rodando" and _t.time()<fim: _t.sleep(0.3)
r=app.r_reexecucoes(None,{})["t2"]; assert r["estado"]=="fim" and r["resultado"]["situacao"], r
app.r_reexec_limpar({"id":"t2"},{}); assert "t2" not in app.r_reexecucoes(None,{})
print("rodar novamente OK")
print("TUDO OK")
