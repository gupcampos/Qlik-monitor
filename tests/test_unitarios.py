"""Testes que rodam em qualquer máquina (Windows, Linux ou na compilação do GitHub), sem Qlik.

Uso:  python tests/test_unitarios.py
Cobre: NTLM, filtros, diagnóstico, leitura de logs, e-mail (com um servidor SMTP de teste)
e a atualização automática (com uma release simulada).
"""
import base64
import binascii
import importlib.util
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
from importlib.machinery import SourceFileLoader

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYW = os.path.join(RAIZ, "python", "qlik_monitor.pyw")


def carregar(caminho, nome="qm"):
    spec = importlib.util.spec_from_loader(nome, SourceFileLoader(nome, caminho))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


os.environ["APPDATA"] = tempfile.mkdtemp()
qm = carregar(PYW)
falhas = []


def caso(nome):
    def deco(fn):
        try:
            fn()
            print("ok   ", nome)
        except Exception as e:  # noqa: BLE001
            falhas.append(nome)
            print("FALHA", nome, "->", repr(e))
        return fn
    return deco


# ---------------------------------------------------------------- NTLM
@caso("MD4 e NTLMv2 (vetores oficiais do MS-NLMP)")
def _():
    assert qm.md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    nt = qm.ntowfv2("User", "Password", "Domain")
    assert nt.hex() == "0c868a403bfd7a93a3001ef22ef02e3f"
    ti = binascii.unhexlify("02000c0044006f006d00610069006e0001000c0053006500720076006500720000000000")
    p = qm.nt_proof(nt, binascii.unhexlify("0123456789abcdef"), qm.ntv2_temp(b"\0" * 8, b"\xaa" * 8, ti))
    assert p.hex() == "68cd0ab851e51c96aabc927bebef6a1c"


# ---------------------------------------------------------------- filtros
def task(tid, nome, tags=(), stream="", status=7, enabled=True, tipo="reload", props=()):
    return {"id": tid, "name": nome, "_tipo": tipo, "enabled": enabled, "tags": [{"name": t} for t in tags],
            "app": {"id": "a" + tid, "name": "App " + nome, "stream": {"name": stream} if stream else None},
            "customProperties": [{"value": v, "definition": {"name": n}} for n, v in props],
            "operational": {"lastExecutionResult": {"status": status}}}


TASKS = [task("1", "PRD Vendas", ["Monitorar_Task"], "Comercial", 8, props=[("Criticidade", "Alta")]),
         task("2", "PRD Estoque", ["Monitorar_Task", "Diario"], "Operacoes", 7),
         task("3", "Teste homolog", ["Dev"], "", 8, enabled=False),
         task("4", "Copia", ["Monitorar_Task"], tipo="external")]


@caso("filtros da seleção de tasks")
def _():
    def sel(**f):
        ff = qm.filtro_padrao()
        ff.update(f)
        return [t["id"] for t in TASKS if qm.filtro_ok(ff, t, {})]
    assert sel(tags=["monitorar_task"]) == ["1", "2"]
    assert sel(tags=["Monitorar_Task", "Diario"], tagsTodas=True) == ["2"]
    assert sel(nome="prd", nomeModo="comeca", excluir="estoque") == ["1"]
    assert sel(stream="comer") == ["1"]
    assert sel(habilitada="nao") == ["3"]
    assert sel(status=["falha"]) == ["1", "3"]
    assert sel(props=[{"nome": "criticidade", "valor": "alta"}]) == ["1"]
    assert sel(tipos=["reload", "external"], tags=["Monitorar_Task"]) == ["1", "2", "4"]
    assert sel(modo="selecao", ids=["3", "4"]) == ["3", "4"]


# ---------------------------------------------------------------- diagnóstico e logs
@caso("diagnóstico por regras")
def _():
    d = qm.diag_regras(None, "LOAD * FROM [lib://Dados/x.qvd]\nError: Cannot open file 'lib://Dados/x.qvd'\nExecution Failed")
    assert d["categoria"] == "Arquivo de origem" and "x.qvd" in d["trecho"]
    d = qm.diag_regras({"statusCode": 8, "details": ["ORA-12170: TNS:Connect timeout occurred"]}, "")
    assert d["categoria"] == "Conexão / consulta ao banco"
    assert qm.diag_regras({"statusCode": 9}, "")["categoria"] == "Task pulada"


@caso("leitura de logs UTF-8 e UTF-16")
def _():
    assert qm.decodificar_log("\ufeffErro é".encode("utf-8")) == "Erro é"
    assert qm.decodificar_log(b"\xff\xfe" + "Erro é".encode("utf-16-le")) == "Erro é"


# ---------------------------------------------------------------- e-mail
class SMTPTeste(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    recebidos = []
    usuario, senha = "monitor@empresa.com", "segredo"


class SMTPHandler(socketserver.StreamRequestHandler):
    def w(self, s):
        self.wfile.write((s + "\r\n").encode())

    def handle(self):
        self.w("220 teste ESMTP")
        autenticado = False
        while True:
            linha = self.rfile.readline().decode("utf-8", "replace").strip()
            if not linha:
                return
            cmd = linha.split(" ")[0].upper()
            if cmd in ("EHLO", "HELO"):
                arg = linha.split(" ", 1)[1] if " " in linha else ""
                import re as _re
                if not _re.match(r"^[A-Za-z0-9.-]+$", arg):  # como o Gmail: EHLO inválido => 501 e fecha
                    self.w("501 5.5.4 HELO/EHLO argument invalid, closing connection.")
                    return
                self.w("250-teste")
                self.w("250-AUTH PLAIN LOGIN")
                self.w("250 8BITMIME")
            elif cmd == "AUTH":
                partes = linha.split(" ")
                cred = base64.b64decode(partes[2]).split(b"\0") if len(partes) > 2 else []
                if len(cred) == 3 and cred[1].decode() == self.server.usuario and cred[2].decode() == self.server.senha:
                    autenticado = True
                    self.w("235 ok")
                else:
                    self.w("535-5.7.8 Username and Password not accepted. For more information, go to")
                    self.w("535 5.7.8  https://support.google.com/mail/?p=BadCredentials xyz - gsmtp")
                    return  # como o Gmail: depois da senha recusada, fecha a conexão
            elif cmd in ("MAIL", "RCPT"):
                self.w("250 ok" if autenticado else "530 autenticação necessária")
            elif cmd == "DATA":
                self.w("354 manda")
                dados = []
                while True:
                    l = self.rfile.readline()
                    if l in (b".\r\n", b".\n", b""):
                        break
                    dados.append(l)
                self.server.recebidos.append(b"".join(dados))
                self.w("250 recebido")
            elif cmd == "QUIT":
                self.w("221 tchau")
                return
            else:
                self.w("250 ok")


def cfg_email(porta, **extra):
    pasta = tempfile.mkdtemp()
    e = qm.normalizar_email({"ativo": True, "servidor": "127.0.0.1", "porta": porta, "seguranca": "nenhuma",
                             "usuario": "monitor@empresa.com", "remetente": "Monitor <monitor@empresa.com>",
                             "destinatarios": "a@empresa.com; b@empresa.com", **extra})
    return {"servidor": "qlik.teste", "pasta": pasta, "filtro": qm.filtro_padrao(), "email": e}


DIA = {"date": "2026-12-17", "generatedAt": "2026-12-17T09:00:05-03:00", "server": "qlik.teste", "tag": "tag “Monitorar_Task”",
       "tasks": [{"id": "t1", "name": "LAI - Extração", "app": "LAI", "statusCode": 8, "status": "FinishedFail", "ranToday": True,
                  "startTime": "2026-12-17T06:00:00-03:00", "details": [], "log": {"available": False, "error": "Não foi possível baixar o log: x"},
                  "diagnostico": {"categoria": "Conexão / consulta ao banco", "causa": "A consulta falhou.", "trecho": "ORA-12170 <timeout>",
                                  "solucao": ["Teste a conexão.", "Rode a query no banco."], "fonte": "regras"}},
                 {"id": "t2", "name": "Vendas", "app": "Vendas", "statusCode": 7, "status": "FinishedSuccess", "ranToday": True, "details": [], "log": {}}]}


@caso("e-mail: envio com login, relatório no corpo e anexo")
def _():
    srv = SMTPTeste(("127.0.0.1", 0), SMTPHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cfg = cfg_email(srv.server_address[1])
        qm.salvar_cred({"user": "EMPRESA\\joao", "pass": "x", "smtpPass": "segredo"})
        with open(os.path.join(cfg["pasta"], "relatorio-2026-12-17.html"), "w", encoding="utf-8") as fh:
            fh.write("<html>relatorio</html>")
        assert qm.enviar_relatorio(cfg, DIA) == ""
        msg = srv.recebidos[-1].decode("utf-8", "replace")
        assert "Subject: Cargas Qlik 17/12: 1 task(s) precisam de" in msg
        assert "a@empresa.com, b@empresa.com" in msg
        assert "relatorio-cargas-qlik-2026-12-17.html" in msg
        import email
        import email.policy
        corpo = email.message_from_bytes(srv.recebidos[-1], policy=email.policy.default)
        html_ = next(p.get_content() for p in corpo.walk() if p.get_content_type() == "text/html" and not p.get_filename())
        assert "LAI - Extração" in html_ and "ORA-12170 &lt;timeout&gt;" in html_ and "Log indisponível" in html_
        # regra 'só quando houver problema'
        so_ok = dict(DIA, tasks=[DIA["tasks"][1]])
        assert "nenhuma task com problema" in qm.enviar_relatorio(cfg, so_ok)
        # senha errada
        qm.salvar_cred({"user": "EMPRESA\\joao", "pass": "x", "smtpPass": "errada"})
        try:
            qm.email_teste(cfg)
            raise AssertionError("senha errada passou")
        except qm.Erro as e:
            assert "recusou o usuário ou a senha" in str(e) and "Username and Password not accepted" in str(e), str(e)
        # STARTTLS num servidor que não oferece
        try:
            qm.email_teste(cfg_email(srv.server_address[1], seguranca="starttls"))
            raise AssertionError("starttls passou")
        except qm.Erro as e:
            assert "segurança" in str(e) or "TLS" in str(e)
        # servidor fora do ar
        try:
            qm.email_teste(cfg_email(1))
            raise AssertionError("porta fechada passou")
        except qm.Erro as e:
            assert "não consegui enviar" in str(e)
    finally:
        srv.shutdown()


@caso("e-mail: nome do computador estranho não derruba o envio (EHLO)")
def _():
    srv = SMTPTeste(("127.0.0.1", 0), SMTPHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    orig = qm.socket.gethostname
    try:
        qm.salvar_cred({"user": "EMPRESA\\joao", "pass": "x", "smtpPass": "segredo"})
        for nome in ("2804:14c:210:27f8::9dcd", "PC_do_João", "", "NOTEBOOK-GUSTAVO.lan"):
            qm.socket.gethostname = lambda n=nome: n
            assert all(c.isalnum() or c in ".-" for c in qm.nome_ehlo()) and qm.nome_ehlo()
            qm.email_teste(cfg_email(srv.server_address[1]))
    finally:
        qm.socket.gethostname = orig
        srv.shutdown()


@caso("e-mail: configuração inválida é recusada")
def _():
    try:
        qm.validar_email_cfg(qm.normalizar_email({"servidor": "smtp", "destinatarios": "sem-arroba"}))
        raise AssertionError("aceitou destinatário inválido")
    except qm.Erro as e:
        assert "destinatário" in str(e)


# ---------------------------------------------------------------- atualização
@caso("atualização: compara versões")
def _():
    t = qm.versao_tupla
    assert t("v3.10.0") > t("3.9.9") > t("3.5") and t("3.5.0") == t("3.5")


@caso("atualização: detecta, baixa, confere, troca o arquivo e reabre")
def _():
    pasta = tempfile.mkdtemp()
    alvo = os.path.join(pasta, "qlik_monitor.pyw")
    shutil.copyfile(PYW, alvo)
    m = carregar(alvo, "qm_copia")
    texto_novo = open(PYW, encoding="utf-8").read().replace('VERSAO = "%s"' % m.VERSAO, 'VERSAO = "99.0.0"')
    release = {"tag_name": "v99.0.0", "body": "Novidades de teste", "html_url": "https://github.com/x/y/releases/tag/v99.0.0",
               "assets": [{"name": "qlik_monitor.pyw", "browser_download_url": "https://github.com/x/qlik_monitor.pyw", "size": 1},
                          {"name": "QlikMonitor.exe", "browser_download_url": "https://github.com/x/QlikMonitor.exe", "size": 1}]}
    m._get_url = lambda url, timeout, limite=None: json.dumps(release).encode() if "api.github.com" in url else texto_novo.encode("utf-8")
    abertos = []
    m.subprocess.Popen = lambda cmd, **kw: abertos.append(cmd)
    info = m.checar_atualizacao()
    assert info["disponivel"] and info["nova"] == "99.0.0" and info["url"].endswith("qlik_monitor.pyw"), info
    m.aplicar_atualizacao(info)
    assert 'VERSAO = "99.0.0"' in open(alvo, encoding="utf-8").read()
    assert os.path.exists(alvo + ".anterior") and abertos and abertos[0][-1] == alvo
    # arquivo corrompido não substitui nada
    m._get_url = lambda url, timeout, limite=None: b"isto nao e python ((("
    info["nova"] = "100.0.0"
    try:
        m.aplicar_atualizacao(info)
        raise AssertionError("aceitou arquivo corrompido")
    except m.Erro:
        pass
    assert 'VERSAO = "99.0.0"' in open(alvo, encoding="utf-8").read()
    # mesma versão: nada a fazer
    m._get_url = lambda url, timeout, limite=None: json.dumps(dict(release, tag_name="v" + m.VERSAO)).encode()
    assert not m.checar_atualizacao()["disponivel"]


@caso("atualização: sem internet não trava")
def _():
    def sem_rede(*a, **k):
        raise OSError("sem rede")
    orig = qm._get_url
    qm._get_url = sem_rede
    try:
        i = qm.checar_atualizacao()
        assert not i["disponivel"] and "não consegui consultar" in i["erro"]
    finally:
        qm._get_url = orig


# ---------------------------------------------------------------- rodar novamente
class QlikFalso:
    """Imita o QRS: depois do start, a task fica 'Started' por algumas leituras e termina com `final`."""
    def __init__(self, status_antes=7, final=7, leituras_rodando=2, recusa=None, log=b"Error: ODBC connection failed\n"):
        self.status, self.final, self.faltam = status_antes, final, leituras_rodando
        self.inicio = "2026-12-27T09:00:00.000Z"
        self.recusa, self.log, self.iniciada, self.cancelado = recusa, log, False, lambda: False
    def __call__(self, *a):
        return self
    def login(self):
        return "falso"
    def iniciar_task(self, tid):
        if self.recusa:
            raise qm.Erro(self.recusa)
        self.iniciada = True
        self.status = 2
        self.inicio = qm.datetime.now(qm.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    def ler_task(self, tid, tipo="reload"):
        if self.iniciada and self.status == 2:
            if self.faltam <= 0:
                self.status = self.final
            self.faltam -= 1
        det = [{"message": "Changing task state to FinishedFail"}] if self.status == 8 else []
        return {"id": tid, "name": "Carga Vendas", "enabled": True, "_tipo": tipo, "app": {"name": "Vendas"},
                "operational": {"lastExecutionResult": {"status": self.status, "startTime": self.inicio,
                                "stopTime": self.inicio, "duration": 1000, "details": det}}}
    def script_log(self, qt, segundos=60):
        return self.log, "teste"


def cfg_reexec():
    pasta = tempfile.mkdtemp()
    cfg = {"servidor": "qlik.teste", "pasta": pasta, "timeoutLog": 30}
    dia = {"date": qm.hoje(), "tasks": [{"id": "t1", "name": "Carga Vendas", "statusCode": 8, "status": "FinishedFail"},
                                        {"id": "t2", "name": "Outra", "statusCode": 7, "status": "FinishedSuccess"}]}
    with open(os.path.join(pasta, "qlik-monitor-%s.json" % dia["date"]), "w", encoding="utf-8") as fh:
        qm.json.dump(dia, fh)
    return cfg


CRED = {"user": "x", "pass": "y"}


@caso("Rodar novamente: task que deu certo roda de novo e o painel é atualizado")
def _():
    cfg, f, avisos = cfg_reexec(), QlikFalso(status_antes=7, final=7), []
    t = qm.reexecutar_task(cfg, CRED, "t2", "Recarga", avisos.append, fabrica=f, intervalo=0)
    assert f.iniciada and t["statusCode"] == 7 and t["reexecutadaEm"]
    dia = qm.carregar_dia(cfg, qm.hoje())
    t2 = [x for x in dia["tasks"] if x["id"] == "t2"][0]
    assert t2["statusCode"] == 7 and t2["reexecucoes"] == 1 and len(dia["tasks"]) == 2
    assert any("iniciada" in a for a in avisos) and any("Rodando" in a for a in avisos)


@caso("Rodar novamente: se falhar, baixa o log e diagnostica")
def _():
    cfg, f = cfg_reexec(), QlikFalso(status_antes=8, final=8)
    t = qm.reexecutar_task(cfg, CRED, "t1", "Recarga", lambda m: None, fabrica=f, intervalo=0)
    assert t["statusCode"] == 8 and t["log"]["available"] and os.path.exists(t["log"]["file"])
    assert t["diagnostico"]["categoria"]
    t1 = [x for x in qm.carregar_dia(cfg, qm.hoje())["tasks"] if x["id"] == "t1"][0]
    assert t1["log"]["available"]


@caso("Rodar novamente: recusa task que já está rodando, sem pedir de novo ao Qlik")
def _():
    f = QlikFalso(status_antes=2)
    try:
        qm.reexecutar_task(cfg_reexec(), CRED, "t1", "Recarga", lambda m: None, fabrica=f, intervalo=0)
        raise AssertionError("devia recusar")
    except qm.Erro as e:
        assert "já está rodando" in str(e) and not f.iniciada


@caso("Rodar novamente: mostra a recusa do Qlik (sem permissão)")
def _():
    f = QlikFalso(recusa="o seu usuário do Qlik não tem permissão para iniciar essa task")
    try:
        qm.reexecutar_task(cfg_reexec(), CRED, "t1", "Recarga", lambda m: None, fabrica=f, intervalo=0)
        raise AssertionError("devia falhar")
    except qm.Erro as e:
        assert "permissão" in str(e)


@caso("Rodar novamente: parar de acompanhar não mexe no painel")
def _():
    cfg, f = cfg_reexec(), QlikFalso(final=7, leituras_rodando=99)
    chamadas = {"n": 0}
    def cancelado():
        chamadas["n"] += 1
        return chamadas["n"] > 3
    try:
        qm.reexecutar_task(cfg, CRED, "t2", "Recarga", lambda m: None, cancelado, fabrica=f, intervalo=0)
        raise AssertionError("devia parar")
    except qm.Cancelado as e:
        assert "continua rodando" in str(e)
    t2 = [x for x in qm.carregar_dia(cfg, qm.hoje())["tasks"] if x["id"] == "t2"][0]
    assert "reexecucoes" not in t2


print()
if falhas:
    print("%d teste(s) falharam: %s" % (len(falhas), ", ".join(falhas)))
    sys.exit(1)
print("Todos os testes passaram.")
