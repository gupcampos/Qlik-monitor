# -*- coding: utf-8 -*-
"""
Monitor de cargas Qlik (versão Python)

Verifica as tasks do Qlik Sense Enterprise on Windows escolhidas por filtros,
baixa o log das que falharam, diagnostica o erro e mostra tudo numa janela.
Aceita log anexado manualmente.

Usa só a biblioteca padrão do Python 3.8+ (nada para instalar com pip).
Dê dois cliques neste arquivo (.pyw) ou em "Abrir Monitor Qlik.bat".
Linha de comando:  pythonw qlik_monitor.pyw [--auto] [arquivo.log]
"""

import base64
import csv
import io
import shutil
import binascii
import email.utils
import smtplib
from email.message import EmailMessage
import ctypes
import glob
import hashlib
import hmac
import html
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSAO = "3.6.0"
REPO_GITHUB = "gupcampos/Qlik-monitor"
CONGELADO = bool(getattr(sys, "frozen", False))  # True quando roda como QlikMonitor.exe
WINDOWS = os.name == "nt"

# ======================================================================
# Andamento (a janela mostra ao vivo)
# ======================================================================

_say_hook = None


def say(msg):
    if _say_hook:
        _say_hook(msg)


class Erro(Exception):
    pass


class TempoEsgotado(Erro):
    pass


class Cancelado(Erro):
    pass


# ======================================================================
# Windows: senha criptografada (DPAPI), mensagens, abrir arquivos
# ======================================================================

if WINDOWS:
    from ctypes import wintypes

    class _BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32

    def _dpapi(data, proteger):
        buf = ctypes.create_string_buffer(data, len(data))
        entrada = _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        saida = _BLOB()
        fn = _crypt32.CryptProtectData if proteger else _crypt32.CryptUnprotectData
        if not fn(ctypes.byref(entrada), None, None, None, None, 0x1, ctypes.byref(saida)):
            raise Erro("o Windows não conseguiu %s a senha" % ("proteger" if proteger else "ler"))
        try:
            return ctypes.string_at(saida.pbData, saida.cbData)
        finally:
            _kernel32.LocalFree(saida.pbData)

    def proteger(b):
        return _dpapi(b, True)

    def desproteger(b):
        return _dpapi(b, False)

    def mensagem(titulo, texto):
        ctypes.windll.user32.MessageBoxW(0, texto, titulo, 0x40)

    def abrir(caminho):
        try:
            os.startfile(caminho)
        except OSError:
            pass

    SEM_JANELA = 0x08000000
else:
    def proteger(b):
        return b

    def desproteger(b):
        return b

    def mensagem(titulo, texto):
        print(titulo, texto)

    def abrir(caminho):
        print("(abrir)", caminho)

    SEM_JANELA = 0


def oculto(args, **kw):
    """Roda um comando do Windows sem abrir janela preta."""
    return subprocess.run(args, capture_output=True, text=True, creationflags=SEM_JANELA, **kw)


# ======================================================================
# Configuração (mesmos arquivos da versão .exe)
# ======================================================================

def pasta_config():
    base = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), ".config")
    p = os.path.join(base, "QlikMonitor")
    os.makedirs(p, exist_ok=True)
    return p


def filtro_padrao():
    return {"modo": "filtros", "ids": [], "tipos": ["reload"], "tags": [], "tagsTodas": False, "nome": "",
            "nomeModo": "contem", "excluir": "", "app": "", "stream": "", "dono": "", "habilitada": "",
            "status": [], "props": [], "modificadaPor": ""}


def normalizar_filtro(cfg):
    f = cfg.get("filtro")
    if not isinstance(f, dict):
        f = filtro_padrao()
        if (cfg.get("tag") or "").strip():
            f["tags"] = [cfg["tag"].strip()]
    base = filtro_padrao()
    base.update({k: v for k, v in f.items() if v is not None})
    for k in ("ids", "tags", "status", "props", "tipos"):
        if not isinstance(base.get(k), list):
            base[k] = []
    if not base["modo"]:
        base["modo"] = "filtros"
    cfg["filtro"] = base
    return base


def carregar_config():
    try:
        with open(os.path.join(pasta_config(), "config.json"), encoding="utf-8") as fh:
            c = json.load(fh)
    except (OSError, ValueError):
        return None
    if not c.get("servidor"):
        return None
    c.setdefault("pasta", r"C:\QlikMonitor")
    c["timeoutLog"] = timeout_valido(c.get("timeoutLog"))
    c["pasta"] = c["pasta"] or r"C:\QlikMonitor"
    c["pastaQlik"] = (c.get("pastaQlik") or "").strip()
    c["email"] = normalizar_email(c.get("email"))
    c["atualizacao"] = normalizar_atualizacao(c.get("atualizacao"))
    normalizar_filtro(c)
    return c


def timeout_valido(v):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return 60
    return max(10, min(900, v))


def limpar_servidor(s):
    s = (s or "").strip()
    for p in ("https://", "http://"):
        if s.startswith(p):
            s = s[len(p):]
    return s.split("/")[0]


def salvar_config(c):
    c["servidor"] = limpar_servidor(c.get("servidor"))
    c["tag"] = (c.get("tag") or "").strip()
    c["pasta"] = (c.get("pasta") or "").strip() or r"C:\QlikMonitor"
    if not c["servidor"]:
        raise Erro("preencha o endereço da QMC")
    f = normalizar_filtro(c)
    validar_filtro(f)
    try:
        os.makedirs(c["pasta"], exist_ok=True)
    except OSError as e:
        raise Erro("não consegui criar a pasta %s: %s" % (c["pasta"], e))
    anterior = carregar_config() or {}
    if c.get("timeoutLog") in (None, ""):
        c["timeoutLog"] = anterior.get("timeoutLog", 60)
    if c.get("pastaQlik") is None:
        c["pastaQlik"] = anterior.get("pastaQlik", "")
    if c.get("email") is None:
        c["email"] = anterior.get("email")
    if c.get("atualizacao") is None:
        c["atualizacao"] = anterior.get("atualizacao")
    out = {"servidor": c["servidor"], "pasta": c["pasta"], "filtro": f, "timeoutLog": timeout_valido(c.get("timeoutLog")),
           "pastaQlik": (c.get("pastaQlik") or "").strip(), "email": normalizar_email(c.get("email")),
           "atualizacao": normalizar_atualizacao(c.get("atualizacao"))}
    if c["tag"]:
        out["tag"] = c["tag"]
    with open(os.path.join(pasta_config(), "config.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=2)
    return out


def arquivo_cred():
    return os.path.join(pasta_config(), "credencial.dat")


def carregar_cred():
    try:
        with open(arquivo_cred(), "rb") as fh:
            c = json.loads(desproteger(fh.read()).decode("utf-8"))
    except Exception:
        return None
    return c if c.get("user") else None


def salvar_cred(c):
    dados = json.dumps({"user": c["user"], "pass": c["pass"], "apiKey": c.get("apiKey", ""),
                        "smtpPass": c.get("smtpPass", "")}).encode("utf-8")
    with open(arquivo_cred(), "wb") as fh:
        fh.write(proteger(dados))


def hoje():
    return datetime.now().strftime("%Y-%m-%d")


def registrar_erro(pasta, msg):
    try:
        with open(os.path.join(pasta, "erros.log"), "a", encoding="utf-8") as fh:
            fh.write("%s  %s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg))
    except OSError:
        pass


# ======================================================================
# NTLMv2 (login do Windows) — só com hashlib/hmac
# ======================================================================

def md4(msg):
    def rl(x, n):
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    ml = len(msg) * 8
    msg = msg + b"\x80"
    msg += b"\x00" * ((56 - len(msg) % 64) % 64)
    msg += struct.pack("<Q", ml)
    F = lambda x, y, z: (x & y) | (~x & z)
    G = lambda x, y, z: (x & y) | (x & z) | (y & z)
    H = lambda x, y, z: x ^ y ^ z
    rounds = [
        (F, 0, (3, 7, 11, 19), list(range(16))),
        (G, 0x5A827999, (3, 5, 9, 13), [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]),
        (H, 0x6ED9EBA1, (3, 9, 11, 15), [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]),
    ]
    for i in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[i:i + 64])
        a, b, c, d = h
        for f, k, s, order in rounds:
            for j in range(16):
                x = X[order[j]] + k
                m = j % 4
                if m == 0:
                    a = rl(a + f(b, c, d) + x, s[0])
                elif m == 1:
                    d = rl(d + f(a, b, c) + x, s[1])
                elif m == 2:
                    c = rl(c + f(d, a, b) + x, s[2])
                else:
                    b = rl(b + f(c, d, a) + x, s[3])
        h = [(v + w) & 0xFFFFFFFF for v, w in zip(h, (a, b, c, d))]
    return struct.pack("<4I", *h)


def u16(s):
    return s.encode("utf-16-le")


def dividir_usuario(user):
    if "\\" in user:
        d, n = user.split("\\", 1)
        return d, n
    return "", user


def ntowfv2(nome, senha, dominio):
    return hmac.new(md4(u16(senha)), u16(nome.upper() + dominio), hashlib.md5).digest()


def ntv2_temp(ts, cc, tinfo):
    return b"\x01\x01\x00\x00\x00\x00\x00\x00" + ts + cc + b"\x00" * 4 + tinfo + b"\x00" * 4


def nt_proof(ntowf, srv, temp):
    return hmac.new(ntowf, srv + temp, hashlib.md5).digest()


def ntlm_negociar():
    flags = 0x1 | 0x2 | 0x4 | 0x200 | 0x8000 | 0x80000 | 0x20000000 | 0x80000000
    return b"NTLMSSP\x00" + struct.pack("<II", 1, flags) + struct.pack("<HHI", 0, 0, 32) * 2


def ntlm_autenticar(chal, user, senha):
    if len(chal) < 32 or chal[:8] != b"NTLMSSP\x00" or struct.unpack("<I", chal[8:12])[0] != 2:
        raise Erro("desafio NTLM inválido")
    flags = struct.unpack("<I", chal[20:24])[0]
    srv = chal[24:32]
    tinfo = b""
    if len(chal) >= 48:
        l, _, off = struct.unpack("<HHI", chal[40:48])
        if l and off + l <= len(chal):
            tinfo = chal[off:off + l]
    dominio, nome = dividir_usuario(user)
    ntowf = ntowfv2(nome, senha, dominio)
    ts, p = None, 0
    while p + 4 <= len(tinfo):
        av, l = struct.unpack("<HH", tinfo[p:p + 4])
        if av == 0:
            break
        if av == 7 and l == 8:
            ts = tinfo[p + 4:p + 12]
        p += 4 + l
    tem_ts = ts is not None
    if ts is None:
        ts = struct.pack("<Q", int(time.time() * 10000000) + 116444736000000000)
    cc = secrets.token_bytes(8)
    temp = ntv2_temp(ts, cc, tinfo)
    prova = nt_proof(ntowf, srv, temp)
    nt = prova + temp
    lm = b"\x00" * 24 if tem_ts else hmac.new(ntowf, srv + cc, hashlib.md5).digest() + cc
    partes = [lm, nt, u16(dominio), u16(nome), b"", b""]
    cab = b"NTLMSSP\x00" + struct.pack("<I", 3)
    off = 64
    for pt in partes:
        cab += struct.pack("<HHI", len(pt), len(pt), off)
        off += len(pt)
    cab += struct.pack("<I", flags & ~(0x40000000 | 0x02000000))
    return cab + b"".join(partes)


# ======================================================================
# Conexão com o QRS pelo endereço da QMC
# ======================================================================

TIPO_ENDPOINT = {"reload": "/reloadtask/full", "external": "/externalprogramtask/full", "usersync": "/usersynctask/full"}
TIPO_NOME = {"reload": "Recarga", "external": "Programa externo", "usersync": "Sincronização de usuários"}
TIPO_ORDEM = ["reload", "external", "usersync"]
STATUS_NOMES = {0: "NeverStarted", 1: "Triggered", 2: "Started", 3: "Queued", 4: "AbortInitiated", 5: "Aborting",
                6: "Aborted", 7: "FinishedSuccess", 8: "FinishedFail", 9: "Skipped", 10: "Retry", 11: "Error", 12: "Reset"}


class Qlik:
    def __init__(self, servidor, user, senha):
        self.srv, self.user, self.senha = servidor, user, senha
        self.base = "https://" + servidor
        self.ua = "Windows"
        self.xrf = "QlikMonitor12345"
        self.ctx = ssl._create_unverified_context()  # certificado autoassinado do Qlik
        self.cookies = {}
        self.conn = None
        self.conn_host = None
        self.cancelado = lambda: False  # a janela liga isso ao botão Cancelar

    def url(self, p):
        return self.base + "/qrs" + p + ("&" if "?" in p else "?") + "xrfkey=" + self.xrf

    def _fechar(self):
        if self.conn:
            try:
                self.conn.close()
            except Exception:
                pass
        self.conn = None

    def once(self, metodo, url, form=None, auth=None, prazo=None, limite=None):
        u = urllib.parse.urlsplit(url)
        caminho = (u.path or "/") + ("?" + u.query if u.query else "")
        corpo = urllib.parse.urlencode(form).encode() if form is not None else None
        cab = {"X-Qlik-Xrfkey": self.xrf, "User-Agent": self.ua}
        if corpo is not None:
            cab["Content-Type"] = "application/x-www-form-urlencoded"
        if auth:
            cab["Authorization"] = auth
        if self.cookies:
            cab["Cookie"] = "; ".join("%s=%s" % kv for kv in self.cookies.items())
        def restante():
            return 120.0 if prazo is None else prazo - time.time()
        for tentativa in (0, 1):
            try:
                if self.cancelado():
                    raise Cancelado("verificação cancelada")
                if restante() <= 0:
                    raise TempoEsgotado("tempo esgotado")
                if self.conn is None or self.conn_host != u.netloc:
                    self._fechar()
                    self.conn = http.client.HTTPSConnection(u.netloc, context=self.ctx, timeout=max(1.0, min(120.0, restante())))
                    self.conn_host = u.netloc
                elif self.conn.sock is not None:
                    self.conn.sock.settimeout(max(1.0, min(120.0, restante())))
                self.conn.timeout = max(1.0, min(120.0, restante()))
                self.conn.request(metodo, caminho, body=corpo, headers=cab)
                r = self.conn.getresponse()
                partes, total = [], 0
                while True:
                    if self.cancelado():
                        self._fechar()
                        raise Cancelado("verificação cancelada")
                    if restante() <= 0:
                        self._fechar()
                        raise TempoEsgotado("tempo esgotado")
                    if self.conn and self.conn.sock is not None:
                        self.conn.sock.settimeout(max(1.0, min(120.0, restante())))
                    bloco = r.read1(65536) if hasattr(r, "read1") else r.read(8192)  # devolve o que já chegou, sem esperar encher
                    if not bloco:
                        break
                    partes.append(bloco)
                    total += len(bloco)
                    if limite and total > limite:
                        self._fechar()
                        raise Erro("o arquivo passou de %d MB e o download foi interrompido" % (limite // (1024 * 1024)))
                dados = b"".join(partes)
                break
            except (Cancelado, TempoEsgotado):
                raise
            except Erro:
                raise
            except socket.timeout:
                self._fechar()
                if prazo is not None and restante() <= 1:
                    raise TempoEsgotado("tempo esgotado")
                if tentativa or auth:
                    raise Erro("o servidor https://%s parou de responder" % self.srv)
            except (http.client.HTTPException, OSError) as e:
                self._fechar()
                if tentativa or auth:
                    raise Erro("não consegui acessar https://%s (%s). Confira o endereço da QMC e se você está na rede da empresa/VPN" % (self.srv, e))
        for sc in r.headers.get_all("Set-Cookie") or []:
            nome, _, resto = sc.partition("=")
            self.cookies[nome.strip()] = resto.split(";", 1)[0]
        if (r.getheader("Connection") or "").lower() == "close":
            self._fechar()
        return r.status, r.headers, dados

    @staticmethod
    def _esquemas(h):
        ntlm = nego = False
        for v in h.get_all("WWW-Authenticate") or []:
            v = v.strip().upper()
            ntlm |= v.startswith("NTLM")
            nego |= v.startswith("NEGOTIATE")
        return ntlm, nego

    def _ntlm(self, metodo, url, form, esquema):
        st, h, b = self.once(metodo, url, form, esquema + " " + base64.b64encode(ntlm_negociar()).decode())
        if st != 401:
            return st, h, b
        chal = None
        for v in h.get_all("WWW-Authenticate") or []:
            p = v.split()
            if len(p) == 2 and p[0].lower() == esquema.lower():
                try:
                    chal = base64.b64decode(p[1])
                except binascii.Error:
                    pass
        if chal is None:
            return st, h, b
        t3 = ntlm_autenticar(chal, self.user, self.senha)
        return self.once(metodo, url, form, esquema + " " + base64.b64encode(t3).decode())

    def send(self, metodo, url, form=None, prazo=None, limite=None):
        tentou = set()
        for _ in range(12):
            st, h, b = self.once(metodo, url, form, prazo=prazo, limite=limite)
            if st == 401 and url not in tentou:
                n, g = self._esquemas(h)
                if n or g:
                    tentou.add(url)
                    st, h, b = self._ntlm(metodo, url, form, "NTLM" if n else "Negotiate")
            if 300 <= st < 400:
                loc = h.get("Location")
                if not loc:
                    return st, h, b, url
                url = urllib.parse.urljoin(url, loc)
                if metodo == "POST":
                    metodo, form = "GET", None
                continue
            return st, h, b, url
        raise Erro("o Qlik redirecionou vezes demais")

    def about(self):
        try:
            st, _, b, _ = self.send("GET", self.url("/about"))
            return st == 200 and "buildVersion" in json.loads(b.decode("utf-8", "replace"))
        except (Erro, ValueError):
            return False

    def login(self):
        self.ua = "Windows"
        if self.about():
            return "login do Windows"
        self.ua = "Mozilla/5.0 (Windows NT 10.0; QlikMonitor)"
        st, _, _, final = self.send("GET", self.url("/about"))
        if "forms_authentication" not in final.lower():
            raise Erro("o Qlik recusou o usuário %s e não mostrou a tela de login (HTTP %d). Confira usuário e senha em Configuração" % (self.user, st))
        self.send("POST", final, {"username": self.user, "pwd": self.senha})
        if self.about():
            return "tela de login"
        raise Erro("o Qlik recusou o usuário ou a senha de %s. Corrija em Configuração" % self.user)

    def get_bytes(self, p, prazo=None, limite=None):
        st, _, b, _ = self.send("GET", self.url(p), prazo=prazo, limite=limite)
        if st != 200:
            raise Erro("o QRS respondeu HTTP %d em %s %s" % (st, p.split("?")[0], b[:200].decode("utf-8", "replace").strip()))
        return b

    def get_json(self, p, prazo=None):
        b = self.get_bytes(p, prazo=prazo)
        try:
            return json.loads(b.decode("utf-8-sig"))
        except ValueError as e:
            raise Erro("resposta inesperada do QRS em %s: %s" % (p.split("?")[0], e))

    def tarefas(self, tipos):
        todas = []
        for tp in tipos:
            try:
                ts = self.get_json(TIPO_ENDPOINT[tp])
            except Erro as e:
                if tp != "reload" and "HTTP 404" in str(e):
                    continue
                raise
            for t in ts:
                t["_tipo"] = tp
            todas.extend(ts)
        return todas

    def donos_apps(self):
        m = {}
        for a in self.get_json("/app/full"):
            o = a.get("owner") or {}
            m[a.get("id")] = "%s\\%s (%s)" % (o.get("userDirectory", ""), o.get("userId", ""), o.get("name", ""))
        return m

    def selecionar(self, f):
        todas = self.tarefas(tipos_busca(f))
        donos = self.donos_apps() if precisa_dono(f) else {}
        return [t for t in todas if filtro_ok(f, t, donos)]

    def catalogo(self):
        cat = {"tags": [], "streams": [], "props": [], "tasks": []}
        for chave, ep in (("tags", "/tag"), ("streams", "/stream")):
            try:
                cat[chave] = [x.get("name", "") for x in self.get_json(ep)]
            except Erro:
                pass
        try:
            for d in self.get_json("/custompropertydefinition/full"):
                if any(str(o).endswith("Task") for o in d.get("objectTypes") or []):
                    cat["props"].append({"nome": d.get("name", ""), "valores": d.get("choiceValues") or []})
        except Erro:
            pass
        bruto = self.tarefas(TIPO_ORDEM)
        for t in bruto:
            ult = ult_exec(t)
            cat["tasks"].append({"id": t.get("id"), "nome": t.get("name", ""), "tipo": TIPO_NOME[t["_tipo"]], "app": assoc(t),
                                 "stream": stream_de(t), "tags": [x.get("name", "") for x in t.get("tags") or []],
                                 "habilitada": bool(t.get("enabled")), "status": STATUS_NOMES.get(ult.get("status", 0), ""),
                                 "statusCode": ult.get("status", 0)})
        return cat, bruto

    def iniciar_task(self, task_id):
        """Pede ao Qlik para rodar a task agora (o mesmo que Start na QMC)."""
        st, _, b, _ = self.send("POST", self.url("/task/%s/start" % urllib.parse.quote(task_id)))
        if st in (200, 201, 204):
            return True
        if st == 403:
            raise Erro("o seu usuário do Qlik não tem permissão para iniciar essa task")
        if st == 404:
            raise Erro("o Qlik não encontrou essa task (ela pode ter sido apagada)")
        raise Erro("o Qlik recusou iniciar a task (HTTP %d) %s" % (st, b[:200].decode("utf-8", "replace").strip()))

    def ler_task(self, task_id, tipo="reload"):
        filtro = urllib.parse.quote("id eq %s" % task_id)
        ts = self.get_json("%s?filter=%s" % (TIPO_ENDPOINT.get(tipo, TIPO_ENDPOINT["reload"]), filtro))
        if not ts:
            raise Erro("o Qlik não encontrou essa task (ela pode ter sido apagada)")
        ts[0]["_tipo"] = tipo
        return ts[0]

    def script_log(self, t, segundos=60):
        """Baixa o log da última execução em até `segundos`; se o QRS falhar, tenta ler o arquivo direto."""
        if t.get("_tipo", "reload") != "reload":
            raise Erro("tasks de %s não geram log de script no Qlik" % TIPO_NOME[t["_tipo"]].lower())
        prazo = time.time() + segundos
        r = ult_exec(t)
        ref = (r.get("fileReferenceID") or "").strip()
        erro_qrs = None
        if not ref or ref == "00000000-0000-0000-0000-000000000000":
            erro_qrs = "a execução não tem referência de log no QRS"
        else:
            try:
                tok = self.get_json("/reloadtask/%s/scriptlog?fileReferenceId=%s" % (t["id"], urllib.parse.quote(ref)), prazo=prazo)
                if not tok.get("value"):
                    raise Erro("o QRS não liberou o download do log")
                return self.get_bytes("/download/reloadtask/%s/scriptlog.txt" % tok["value"], prazo=prazo, limite=LIMITE_LOG), "QRS"
            except TempoEsgotado:
                raise TempoEsgotado("o download passou de %d segundos e foi cancelado" % segundos)
            except Cancelado:
                raise
            except Erro as e:
                erro_qrs = str(e)
        loc = (r.get("scriptLogLocation") or "").strip()
        if loc:
            b = ler_arquivo_com_prazo(loc, max(5.0, prazo - time.time()))
            if b is not None:
                return b, "pasta de logs"
        raise Erro(erro_qrs)


LIMITE_LOG = 100 * 1024 * 1024  # logs maiores que isso não são baixados


def ler_arquivo_com_prazo(caminho, segundos):
    """Lê um arquivo (às vezes numa pasta de rede lenta) sem travar: desiste depois de `segundos`."""
    res = {}

    def ler():
        try:
            if os.path.getsize(caminho) > LIMITE_LOG:
                return
            with open(caminho, "rb") as fh:
                res["b"] = fh.read()
        except OSError:
            pass
    th = threading.Thread(target=ler, daemon=True)
    th.start()
    th.join(segundos)
    return res.get("b")


def ult_exec(t):
    return ((t.get("operational") or {}).get("lastExecutionResult")) or {}


def assoc(t):
    app = t.get("app") or {}
    if app.get("name"):
        return app["name"]
    if t.get("path"):
        return t["path"]
    return (t.get("userDirectory") or {}).get("name", "")


def stream_de(t):
    return ((t.get("app") or {}).get("stream") or {}).get("name", "")


# ======================================================================
# Filtros (os da lista de tasks da QMC) ou seleção à mão
# ======================================================================

STATUS_GRUPO = {"sucesso": [7], "falha": [8, 11], "abortada": [4, 5, 6], "pulada": [9], "nunca": [0, 12], "andamento": [1, 2, 3, 10]}
STATUS_GRUPO_NOME = {"sucesso": "sucesso", "falha": "falha", "abortada": "abortada", "pulada": "pulada", "nunca": "nunca executou", "andamento": "em andamento"}


def low(s):
    return (s or "").strip().lower()


def tipos_busca(f):
    if f.get("modo") == "selecao":
        return TIPO_ORDEM
    ts = [t for t in TIPO_ORDEM if t in (f.get("tipos") or [])]
    return ts or ["reload"]


def precisa_dono(f):
    return f.get("modo") != "selecao" and bool(low(f.get("dono")))


def validar_filtro(f):
    if f.get("modo") == "selecao":
        if not f.get("ids"):
            raise Erro("escolha pelo menos uma task na lista")
        return
    if f.get("nomeModo") == "regex" and (f.get("nome") or "").strip():
        try:
            re.compile(f["nome"].strip(), re.I)
        except re.error as e:
            raise Erro("expressão regular do nome inválida: %s" % e)


def filtro_ok(f, t, donos):
    if f.get("modo") == "selecao":
        return low(t.get("id")) in {low(i) for i in f.get("ids") or []}
    if t.get("_tipo") not in tipos_busca(f):
        return False
    tags = f.get("tags") or []
    if tags:
        tem = {low(x.get("name")) for x in t.get("tags") or []}
        n = sum(1 for w in tags if low(w) in tem)
        if (f.get("tagsTodas") and n < len(tags)) or (not f.get("tagsTodas") and n == 0):
            return False
    q = low(f.get("nome"))
    if q:
        nm, modo = low(t.get("name")), f.get("nomeModo") or "contem"
        if modo == "comeca":
            ok = nm.startswith(q)
        elif modo == "termina":
            ok = nm.endswith(q)
        elif modo == "igual":
            ok = nm == q
        elif modo == "regex":
            try:
                ok = re.search(f["nome"].strip(), t.get("name", ""), re.I) is not None
            except re.error:
                ok = False
        else:
            ok = q in nm
        if not ok:
            return False
    for x in (f.get("excluir") or "").split(","):
        if low(x) and low(x) in low(t.get("name")):
            return False
    if low(f.get("app")) and low(f.get("app")) not in low(assoc(t)):
        return False
    if low(f.get("stream")) and low(f.get("stream")) not in low(stream_de(t)):
        return False
    if low(f.get("dono")):
        app_id = (t.get("app") or {}).get("id")
        if not app_id or low(f.get("dono")) not in low(donos.get(app_id, "")):
            return False
    hab = f.get("habilitada") or ""
    if (hab == "sim" and not t.get("enabled")) or (hab == "nao" and t.get("enabled")):
        return False
    st = f.get("status") or []
    if st and ult_exec(t).get("status", 0) not in [c for g in st for c in STATUS_GRUPO.get(g, [])]:
        return False
    for p in f.get("props") or []:
        if not low(p.get("nome")):
            continue
        if not any(low((cp.get("definition") or {}).get("name")) == low(p.get("nome")) and
                   (not low(p.get("valor")) or low(cp.get("value")) == low(p.get("valor")))
                   for cp in t.get("customProperties") or []):
            return False
    if low(f.get("modificadaPor")) and low(f.get("modificadaPor")) not in low(t.get("modifiedByUserName")):
        return False
    return True


def descrever_filtro(f):
    if f.get("modo") == "selecao":
        n = len(f.get("ids") or [])
        return "1 task escolhida" if n == 1 else "%d tasks escolhidas" % n
    q = lambda s: "“%s”" % s.strip()
    p = []
    tags = f.get("tags") or []
    if len(tags) == 1:
        p.append("tag " + q(tags[0]))
    elif tags:
        p.append("tags " + (" e " if f.get("tagsTodas") else " ou ").join(q(t) for t in tags))
    if (f.get("nome") or "").strip():
        m = {"comeca": "começa com", "termina": "termina com", "igual": "igual a", "regex": "regex"}.get(f.get("nomeModo"), "contém")
        p.append("nome %s %s" % (m, q(f["nome"])))
    for chave, rot in (("excluir", "sem"), ("app", "app"), ("stream", "stream"), ("dono", "dono")):
        if (f.get(chave) or "").strip():
            p.append("%s %s" % (rot, q(f[chave])))
    for pr in f.get("props") or []:
        if (pr.get("nome") or "").strip():
            p.append("%s = %s" % (pr["nome"], q(pr["valor"])) if (pr.get("valor") or "").strip() else "com " + q(pr["nome"]))
    if f.get("habilitada") == "sim":
        p.append("habilitadas")
    elif f.get("habilitada") == "nao":
        p.append("desabilitadas")
    if f.get("status"):
        p.append("status " + "/".join(STATUS_GRUPO_NOME.get(g, g) for g in f["status"]))
    if (f.get("modificadaPor") or "").strip():
        p.append("modificada por " + q(f["modificadaPor"]))
    tipos = tipos_busca(f)
    if tipos != ["reload"]:
        p.insert(0, " + ".join(TIPO_NOME[t].lower() for t in tipos))
    return " · ".join(p) or "todas as tasks de recarga"


# ======================================================================
# Diagnóstico: regras de erros conhecidos e, com chave, o Claude
# ======================================================================

REGRAS = [
    (r"cannot open file|não é possível abrir o arquivo|nao e possivel abrir|path not found|the system cannot find the (file|path)|could not find file|file not found", "Arquivo de origem",
     "O script tentou ler um arquivo (QVD, Excel, CSV) que não existe no caminho ou que a conta de serviço do Qlik não consegue acessar.",
     ["Confira se o arquivo existe no caminho exato mostrado no log, com data de hoje.", "Se o arquivo é gerado por outra task ou sistema, veja se esse processo terminou antes desta carga (gatilho \"quando a task X terminar\").", "Teste o acesso com a conta de serviço do Qlik (não a sua): leitura na pasta e no compartilhamento.", "Use conexões lib:// em vez de unidades mapeadas (G:\\), que não existem para a conta de serviço."]),
    (r"field ['\"]?[^'\"\n]*['\"]? not found|campo ['\"]?[^'\"\n]*['\"]? não encontrado|field not found|unknown field", "Campo inexistente",
     "O script referencia um campo que não existe mais na origem ou foi renomeado.",
     ["Localize no log o nome do campo e a tabela da instrução que falhou.", "Compare com a estrutura atual da tabela/arquivo de origem (coluna renomeada, removida ou com maiúsculas diferentes).", "Ajuste o script ou crie um alias; se a coluna pode faltar, trate antes do LOAD."]),
    (r"table ['\"]?[^'\"\n]*['\"]? not found|tabela ['\"]?[^'\"\n]*['\"]? não encontrada|table not found", "Tabela não encontrada",
     "Um RESIDENT, DROP, JOIN ou STORE usa uma tabela que não existe naquele ponto do script.",
     ["Veja se a tabela foi concatenada automaticamente a outra com os mesmos campos (ela some com o nome original). Use NoConcatenate.", "Confira se o LOAD que cria a tabela rodou sem erro e se a ordem das seções está certa.", "Cheque se a tabela foi descartada (DROP) antes do uso."]),
    (r"login failed|falha (de|no) logon|invalid (user|password|credentials)|senha inválida|authentication failed|password expired|senha expirada|ORA-01017|ORA-28001", "Credencial do banco",
     "A conexão com o banco recusou o usuário ou a senha (senha expirada, usuário bloqueado ou alterado).",
     ["Abra a conexão no Data load editor ou em QMC > Data connections e teste com as credenciais atuais.", "Peça ao DBA para ver se o usuário está bloqueado ou se a senha expirou; atualize a senha na data connection.", "Se usa autenticação do Windows, confirme que a conta de serviço do Qlik tem acesso ao banco."]),
    (r"ORA-\d+|SQL##f|SQLSTATE|ErrorSource:|ODBC|OLE ?DB|connector reply error|sql server|could not connect|connection (refused|reset|failed)|network-related|TNS:", "Conexão / consulta ao banco",
     "A consulta ao banco de dados falhou: banco indisponível, rede, timeout ou erro na própria query.",
     ["Leia a mensagem do banco no log (ErrorMsg / ORA- / SQLSTATE): ela diz se é conexão, permissão ou sintaxe.", "Teste a conexão pela QMC ou pelo Data load editor.", "Rode a query direto no banco para ver se ainda funciona (tabela/coluna alterada, permissão retirada).", "Se for intermitente, veja a janela de manutenção do banco e configure retentativas na task."]),
    (r"timeout|timed out|tempo limite|tempo esgotado", "Tempo esgotado",
     "Uma operação demorou mais que o limite (consulta ao banco, rede ou o timeout da própria task).",
     ["Veja no log qual instrução estava rodando quando estourou.", "Otimize a consulta (carga incremental, filtros, índices) ou aumente o timeout do driver.", "Em QMC > Tasks > Execution, confira o \"Task session timeout\".", "Evite que esta task rode junto com outras cargas pesadas."]),
    (r"out of memory|outofmemory|memória insuficiente|not enough memory|allocated memory|working set|insufficient memory", "Memória",
     "O motor do Qlik ficou sem memória durante a carga.",
     ["Veja no log a tabela que estava carregando; joins sem chave correta multiplicam linhas.", "Reduza colunas e linhas (carga incremental, só campos usados).", "Verifique o uso de memória do servidor no horário e os limites de working set do Engine na QMC.", "Distribua as cargas pesadas em horários diferentes."]),
    (r"data connection[^\n]*(not found|could not be found|não encontrad)|lib://[^\n]*(not found|could not|não)|connection ['\"][^'\"\n]*['\"] (not found|does not exist)", "Data connection",
     "A conexão lib:// usada no script não existe, foi renomeada ou o dono da task não tem permissão sobre ela.",
     ["Confira em QMC > Data connections se o nome está exatamente igual ao do script.", "Verifique as regras de segurança: quem executa a task precisa de leitura na conexão.", "Se a conexão foi recriada, ajuste o nome no script."]),
    (r"access (is )?denied|acesso negado|permission denied|not authorized|unauthorized|forbidden|\b403\b", "Permissão",
     "A conta que executa a carga não tem permissão no recurso acessado (pasta, arquivo, banco ou conexão).",
     ["Identifique no log qual recurso foi negado.", "Dê permissão à conta de serviço do Qlik (ou ao dono da task) nesse recurso.", "Confira as regras de segurança da QMC para data connections."]),
    (r"no space left|not enough space|espaço insuficiente|disk (is )?full|disco cheio", "Disco cheio",
     "Não há espaço em disco para gravar QVDs, logs ou o próprio app.",
     ["Libere espaço no compartilhamento do Qlik (logs antigos, QVDs obsoletos).", "Monitore o espaço livre do servidor e do share."]),
    (r"syntax error|erro de sintaxe|unexpected token|unexpected end|unknown statement|instrução desconhecida", "Sintaxe do script",
     "Há um erro de sintaxe no script de carga (vírgula, parênteses, aspas ou ponto e vírgula).",
     ["Abra o app no Data load editor e use o depurador para achar a linha.", "Veja se alguém editou o script recentemente ou se uma variável vazia gerou um SQL inválido."]),
    (r"not a valid qvd|corrupt|corrompid|bad qvd|unexpected end of qvd", "QVD corrompido",
     "O QVD de origem está incompleto ou corrompido, geralmente porque a carga que o gera falhou no meio.",
     ["Rode de novo a task que gera esse QVD e confira se terminou com sucesso.", "Garanta que esta task só comece quando a geradora terminar."]),
    (r"aborted|abortad|reload was cancelled|cancelad", "Execução abortada",
     "A recarga foi interrompida, por um usuário, pelo timeout da task ou por reinício de serviço.",
     ["Veja no histórico da task na QMC quem ou qual evento abortou.", "Se foi o timeout, revise o \"Task session timeout\" e o tempo normal da carga.", "Confira se os serviços do Qlik foram reiniciados no horário."]),
    (r"engine[^\n]*(not available|unavailable|indisponível)|no (available )?engine|node[^\n]*unavailable|scheduler[^\n]*(not|unable)", "Infraestrutura Qlik",
     "O scheduler não conseguiu um engine/nó disponível para executar a carga.",
     ["Confira em QMC > Nodes e Service cluster se os serviços estão rodando.", "Veja os logs do Scheduler e do Engine no horário da falha.", "Reexecute a task quando o nó estiver disponível."]),
    (r"general script error|erro geral de script|execution failed|execution of script failed", "Erro de script",
     "O script parou com erro; a instrução logo acima, no log, é a que falhou.",
     ["Leia as linhas imediatamente anteriores ao erro no log para achar a instrução.", "Abra o app e rode a carga no Data load editor para reproduzir."]),
]
REGRAS = [(re.compile(r, re.I), c, causa, sol) for r, c, causa, sol in REGRAS]
CATEGORIAS = [c for _, c, _, _ in REGRAS] + ["Outro"]
LINHA_ERRO = re.compile(r"error|erro|fail|falh|exception|denied|negado|not found|não encontrad|aborted|abortad|ORA-\d|SQLSTATE|timeout", re.I)


def linhas(s):
    return s.replace("\r\n", "\n").split("\n")


def trecho_log(txt, maximo=30000):
    L = linhas(txt)
    marcadas = set()
    for i, l in enumerate(L):
        if LINHA_ERRO.search(l):
            marcadas.update(range(max(0, i - 6), min(len(L), i + 4)))
    idx = sorted(marcadas)[-250:]
    out = "--- linhas com erro (com contexto) ---\n" + "".join("%d: %s\n" % (i + 1, L[i]) for i in idx)
    out += "--- últimas 120 linhas do log ---\n" + "\n".join(L[-120:])
    return out[-maximo:]


def ultima_linha_erro(txt):
    for l in reversed(linhas(txt)):
        if l.strip() and LINHA_ERRO.search(l):
            return l.strip()[:400]
    return ""


def tipo_task(t):
    c = t.get("statusCode", 0)
    if c == 7:
        return "ok" if t.get("ranToday") else "notrun"
    if c in (6, 8, 11):
        return "fail"
    if c == 9:
        return "skip"
    if 1 <= c <= 5 or c == 10:
        return "run"
    return "notrun"


def diag_regras(t, txt):
    if t and t.get("statusCode") == 9:
        return {"categoria": "Task pulada", "causa": "A task foi pulada porque a task da qual ela depende não terminou com sucesso.", "trecho": "",
                "solucao": ["Resolva primeiro a falha da task anterior na cadeia.", "Depois reexecute esta task na QMC ou aguarde o próximo gatilho."], "fonte": "regras"}
    if t and tipo_task(t) == "notrun":
        return {"categoria": "Não executou hoje", "causa": "A última execução não é de hoje: a task não foi disparada.", "trecho": "",
                "solucao": ["Em QMC > Tasks, veja se a task e o gatilho estão habilitados.", "Se o gatilho depende de outra task, veja se a anterior falhou.", "Confira se o serviço Qlik Sense Scheduler estava rodando no horário."], "fonte": "regras"}
    src = (trecho_log(txt, 20000) if txt else "") + "\n" + "\n".join((t or {}).get("details") or [])
    for rx, cat, causa, sol in REGRAS:
        if rx.search(src):
            linha = ""
            for l in reversed(linhas(src)):
                if rx.search(l):
                    linha = re.sub(r"^\d+:\s?", "", l).strip()[:400]
                    break
            return {"categoria": cat, "causa": causa, "trecho": linha, "solucao": sol, "fonte": "regras"}
    if txt:
        return {"categoria": "Não identificado", "causa": "Nenhum padrão conhecido no log. A linha de erro mais provável está abaixo.", "trecho": ultima_linha_erro(txt),
                "solucao": ["Leia o log ao redor da linha marcada.", "Cadastre a chave do Claude em Configuração para uma análise completa do log."], "fonte": "regras"}
    return {"categoria": "Não identificado", "causa": "Sem log e sem mensagem que identifique o erro.", "trecho": "",
            "solucao": ["Anexe o log manualmente pelo botão “Anexar log” no cartão da task.", "Na QMC: Tasks > selecione a task > histórico > Download script log."], "fonte": "regras"}


MODELO_CLAUDE = "claude-sonnet-5-5"


def diag_claude(chave, t, txt):
    t = t or {}
    det = "\n".join(t.get("details") or []) or "(nenhuma)"
    parte_log = ('Log da recarga (trechos selecionados, com número da linha):\n"""\n' + trecho_log(txt) + '\n"""') if txt else \
        "O log NÃO está disponível. Baseie-se só nas mensagens da QMC e diga o que falta para confirmar."
    prompt = """Você é especialista em Qlik Sense Enterprise on Windows (QMC, QRS, Scheduler, Engine e script de carga). Analise a falha de uma recarga e diga a causa e como resolver.

Task: %s
App: %s
Status na QMC: %s
Início: %s
Mensagens da QMC:
%s

%s

Responda SOMENTE com um JSON válido, em português do Brasil, neste formato:
{"categoria":"uma das categorias da lista abaixo","causa":"1 a 3 frases dizendo o que falhou e por quê","trecho":"a linha exata do log que mostra o erro, ou vazio","solucao":["passo concreto 1","passo 2"],"prevencao":"1 frase","confianca":"alta|média|baixa"}
Para "categoria", use exatamente uma destas: %s. Use "Outro" só se nenhuma servir.
Seja específico: cite nomes de tabela, campo, arquivo ou conexão que aparecem no log.""" % (
        t.get("name", "(log avulso)"), t.get("app", "—"), t.get("status", "—"), t.get("startTime", "—"), det, parte_log, ", ".join(CATEGORIAS))
    corpo = json.dumps({"model": MODELO_CLAUDE, "max_tokens": 2000, "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=corpo, method="POST",
                                 headers={"x-api-key": chave, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=150) as r:
            resp = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise Erro("API do Claude respondeu HTTP %d: %s" % (e.code, e.read()[:200].decode("utf-8", "replace")))
    texto = "".join(c.get("text", "") for c in resp.get("content", []) if c.get("type") == "text")
    a, b = texto.find("{"), texto.rfind("}")
    if a < 0 or b < a:
        raise Erro("resposta do Claude fora do formato")
    j = json.loads(texto[a:b + 1])
    sol = j.get("solucao")
    sol = [str(x) for x in sol] if isinstance(sol, list) else ([str(sol)] if sol else [])
    cat = (j.get("categoria") or "").strip()
    cat = next((c for c in CATEGORIAS if c.lower() == cat.lower()), "Outro" if cat else "Não identificado")
    return {"categoria": cat, "causa": j.get("causa", ""), "trecho": j.get("trecho", ""), "solucao": sol,
            "prevencao": j.get("prevencao", ""), "confianca": j.get("confianca", ""), "fonte": "Claude"}


def pergunta_chat(t, txt):
    """Texto pronto para colar numa conversa no claude.ai (opção gratuita, sem chave de API)."""
    t = t or {}
    d = t.get("diagnostico") or {}
    linhas_ = ["Cuido das cargas do Qlik Sense Enterprise on Windows. " + (
        "Uma task de recarga falhou. Me ajude a entender a causa e como resolver." if t else
        "Uma recarga falhou. Me ajude a entender a causa e como resolver."), ""]
    if t:
        linhas_ += ["Task: %s" % t.get("name", ""), "Tipo: %s" % (t.get("tipo") or "Recarga"),
                    "App: %s%s" % (t.get("app") or "—", (" (stream %s)" % t["stream"]) if t.get("stream") else ""),
                    "Status na QMC: %s" % t.get("status", "—"), "Início: %s" % (_fmt_t(t.get("startTime")) if t.get("startTime") else "—")]
        if t.get("details"):
            linhas_ += ["Mensagens da QMC:"] + ["- " + m for m in t["details"]]
    if d.get("categoria"):
        linhas_ += ["Pré-diagnóstico automático: %s — %s" % (d["categoria"], d.get("causa", ""))]
    linhas_.append("")
    if txt:
        linhas_ += ["Trecho do log da recarga (linhas com erro, com o número da linha, e o final do log):", "```", trecho_log(txt, 20000), "```"]
    elif t and tipo_task(t) == "fail":
        linhas_ += ["O log desta execução não está disponível (%s)." % ((t.get("log") or {}).get("error") or "não foi possível baixar")]
    elif t and tipo_task(t) == "notrun":
        linhas_ += ["A task não executou hoje: a última execução é de outro dia."]
    elif t and tipo_task(t) == "skip":
        linhas_ += ["A task foi pulada (Skipped) pelo Scheduler."]
    linhas_ += ["", "Responda em português:", "1. Qual é a causa mais provável? Cite a linha do log que mostra isso.",
                "2. Quais passos concretos devo seguir para resolver (no script, na QMC, no banco ou no servidor)?",
                "3. Como evitar que aconteça de novo?", "Se faltar informação para ter certeza, diga o que devo verificar."]
    return "\n".join(linhas_)


def diagnosticar(chave, t, txt):
    if chave and (t is None or tipo_task(t) == "fail"):
        try:
            return diag_claude(chave, t, txt)
        except Exception as e:
            say("Análise pelo Claude indisponível (%s); usando as regras." % e)
    return diag_regras(t, txt)


def decodificar_log(b):
    if b[:2] == b"\xff\xfe":
        return b[2:].decode("utf-16-le", "replace")
    if b[:2] == b"\xfe\xff":
        return b[2:].decode("utf-16-be", "replace")
    if b[:3] == b"\xef\xbb\xbf":
        return b[3:].decode("utf-8", "replace")
    if b[1:2000:2].count(0) > 300:
        return b.decode("utf-16-le", "replace")
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("cp1252", "replace")


def limitar_log(s):
    maximo = 300 * 1024
    return s if len(s) <= maximo else s[:20000] + "\n...[meio do log cortado pelo monitor]...\n" + s[-(maximo - 20000):]


# ======================================================================
# Verificação do dia
# ======================================================================

def ler_data(s):
    if not s:
        return None
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?", s)
    if not m:
        return None
    y, mo, d, h, mi, se, fr, tz = m.groups()
    if int(y) < 1900:
        return None
    us = int((fr or "0")[:6].ljust(6, "0"))
    if tz in (None, "Z"):
        tzinfo = timezone.utc
    else:
        sinal = 1 if tz[0] == "+" else -1
        tz = tz[1:].replace(":", "")
        from datetime import timedelta
        tzinfo = timezone(sinal * timedelta(hours=int(tz[:2]), minutes=int(tz[2:])))
    return datetime(int(y), int(mo), int(d), int(h), int(mi), int(se), us, tzinfo).astimezone()


ROTULO = {"fail": "falhou", "notrun": "não rodou hoje", "skip": "pulada", "run": "em execução", "ok": "sucesso"}


def nome_arquivo(s):
    return re.sub(r'[\\/:*?"<>|]', "_", s).strip()


def verificar(cfg, cred, cancelado=lambda: False):
    say("Conectando em https://%s como %s…" % (cfg["servidor"], cred["user"]))
    q = Qlik(cfg["servidor"], cred["user"], cred["pass"])
    q.cancelado = cancelado
    limite = timeout_valido(cfg.get("timeoutLog"))
    say("Conectado (%s)." % q.login())
    f = cfg["filtro"]
    desc = descrever_filtro(f)
    try:
        qts = q.selecionar(f)
    except Erro as e:
        raise Erro("não consegui listar as tasks: %s" % e)
    say("%d tasks selecionadas (%s)." % (len(qts), desc))
    if not qts:
        say("Atenção: nenhuma task atende aos filtros. Revise a seleção em Configuração.")
    agora = datetime.now().astimezone()
    data = agora.strftime("%Y-%m-%d")
    pasta_log = os.path.join(cfg["pasta"], "logs", data)
    os.makedirs(pasta_log, exist_ok=True)
    dia = {"tool": "qlik-monitor", "version": 1, "generatedAt": agora.isoformat(timespec="seconds"), "date": data,
           "server": cfg["servidor"], "tag": desc, "tasks": []}
    chave = cred.get("apiKey", "")
    for qt in qts:
        if cancelado():
            raise Cancelado("verificação cancelada por você; nada foi salvo")
        try:
            t = montar_task(q, qt, agora, chave, limite, pasta_log)
        except Cancelado:
            raise Cancelado("verificação cancelada por você; nada foi salvo")
        dia["tasks"].append(t)
    salvar_dia(cfg, dia)
    say("Pronto: %d tasks verificadas, %d precisam de atenção." % (len(dia["tasks"]), problemas(dia)))
    return dia


def montar_task(q, qt, agora, chave, limite, pasta_log, aviso=None):
    """Transforma a task do QRS no registro do dia: status, horários, log (se falhou) e diagnóstico."""
    aviso = aviso or say
    r = ult_exec(qt)
    ini, fim = ler_data(r.get("startTime")), ler_data(r.get("stopTime"))
    t = {"id": qt.get("id"), "name": qt.get("name", ""), "tipo": TIPO_NOME[qt["_tipo"]], "app": assoc(qt), "stream": stream_de(qt),
         "enabled": bool(qt.get("enabled")), "statusCode": r.get("status", 0), "status": STATUS_NOMES.get(r.get("status", 0), ""),
         "startTime": ini.isoformat(timespec="seconds") if ini else "", "stopTime": fim.isoformat(timespec="seconds") if fim else "",
         "duration": r.get("duration") or 0, "ranToday": bool(ini and ini.date() == agora.date()),
         "details": [d.get("message") for d in r.get("details") or [] if d.get("message")], "log": {"available": False}}
    k = tipo_task(t)
    aviso("%s — %s" % (t["name"], ROTULO[k]))
    txt = ""
    if k == "fail":
        aviso("Baixando o log de %s (limite de %d s)…" % (t["name"], limite))
        try:
            b, origem = q.script_log(qt, limite)
            txt = limitar_log(decodificar_log(b))
            os.makedirs(pasta_log, exist_ok=True)
            arq = os.path.join(pasta_log, nome_arquivo(t["name"]) + ".log")
            with open(arq, "wb") as fh:
                fh.write(b)
            t["log"] = {"available": True, "text": txt, "source": origem, "file": arq}
        except Cancelado:
            raise
        except Erro as e:
            t["log"] = {"available": False, "error": "Não foi possível baixar o log: %s" % e}
            aviso("Log indisponível: %s" % e)
    if k in ("fail", "notrun", "skip"):
        if k == "fail":
            aviso("Diagnosticando %s…" % t["name"])
        t["diagnostico"] = diagnosticar(chave, t, txt)
    return t


# ======================================================================
# Rodar uma task novamente (o mesmo que o botão Start da QMC)
# ======================================================================

TIPO_POR_NOME = {v: k for k, v in TIPO_NOME.items()}
STATUS_RODANDO = (1, 2, 3, 4, 5, 10)
REEXEC_MAX_HORAS = 6


def reexecutar_task(cfg, cred, task_id, tipo_nome, aviso, cancelado=lambda: False, fabrica=None, intervalo=5.0):
    """Inicia a task no Qlik, acompanha até terminar e atualiza o painel de hoje com o novo resultado.

    Devolve o registro da task (como no painel). `fabrica` e `intervalo` existem para os testes.
    """
    tipo = TIPO_POR_NOME.get(tipo_nome or "Recarga", "reload")
    q = (fabrica or Qlik)(cfg["servidor"], cred["user"], cred["pass"])
    q.cancelado = cancelado
    q.login()
    antes = q.ler_task(task_id, tipo)
    if ult_exec(antes).get("status") in STATUS_RODANDO:
        raise Erro("a task já está rodando no Qlik; espere ela terminar")
    inicio_ref = ler_data(ult_exec(antes).get("startTime"))
    pedido = datetime.now().astimezone()
    q.iniciar_task(task_id)
    aviso("Task iniciada no Qlik às %s. Acompanhando…" % pedido.strftime("%H:%M"))
    comecou = False
    limite_espera = time.time() + REEXEC_MAX_HORAS * 3600
    while True:
        if cancelado():
            raise Cancelado("parei de acompanhar (a task continua rodando no Qlik)")
        time.sleep(intervalo)
        qt = q.ler_task(task_id, tipo)
        r = ult_exec(qt)
        st = r.get("status", 0)
        ini = ler_data(r.get("startTime"))
        nova = ini is not None and (inicio_ref is None or ini > inicio_ref)
        if st in STATUS_RODANDO:
            if not comecou:
                aviso("Rodando no Qlik (%s)…" % STATUS_NOMES.get(st, st))
            comecou = True
        elif nova or comecou:
            break  # terminou: esta é a execução que pedimos
        elif time.time() - pedido.timestamp() > 300:
            raise Erro("o Qlik aceitou o pedido, mas a task não começou em 5 minutos. Confira na QMC se o Scheduler está rodando")
        if time.time() > limite_espera:
            raise Erro("a task passou de %d horas rodando; parei de acompanhar (ela continua no Qlik)" % REEXEC_MAX_HORAS)
    agora = datetime.now().astimezone()
    pasta_log = os.path.join(cfg["pasta"], "logs", agora.strftime("%Y-%m-%d"))
    t = montar_task(q, qt, agora, cred.get("apiKey", ""), timeout_valido(cfg.get("timeoutLog")), pasta_log, aviso)
    t["reexecutadaEm"] = agora.isoformat(timespec="seconds")
    atualizar_task_no_dia(cfg, t)
    return t


def atualizar_task_no_dia(cfg, t):
    """Troca o resultado da task no painel de hoje (se a verificação de hoje já existe)."""
    try:
        dia = carregar_dia(cfg, hoje())
    except Erro:
        return False
    for i, x in enumerate(dia["tasks"]):
        if x.get("id") == t["id"]:
            t["reexecucoes"] = int(x.get("reexecucoes") or 0) + 1
            dia["tasks"][i] = t
            salvar_dia(cfg, dia)
            return True
    return False


def problemas(dia):
    return sum(1 for t in dia["tasks"] if tipo_task(t) in ("fail", "notrun", "skip"))


def salvar_dia(cfg, dia):
    os.makedirs(cfg["pasta"], exist_ok=True)
    try:
        with open(os.path.join(cfg["pasta"], "qlik-monitor-%s.json" % dia["date"]), "w", encoding="utf-8") as fh:
            json.dump(dia, fh, ensure_ascii=False, indent=2)
    except OSError as e:
        raise Erro("não consegui gravar em %s: %s" % (cfg["pasta"], e))
    rel = os.path.join(cfg["pasta"], "relatorio-%s.html" % dia["date"])
    with open(rel, "w", encoding="utf-8") as fh:
        fh.write(relatorio_dia(dia))
    try:
        feitos = exportar_qlik(cfg)
        if cfg.get("pastaQlik") and cfg["pastaQlik"].strip() in feitos:
            say("Tabelas CSV atualizadas em %s." % cfg["pastaQlik"].strip())
    except Erro:
        pass  # já registrado; a verificação continua valendo
    return rel


DATA_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


# ======================================================================
# Exportação das tabelas em CSV
# ======================================================================

DIAS_EXPORTADOS = 120
SITUACAO = {"fail": "Falhou", "notrun": "Não rodou hoje", "skip": "Pulada", "run": "Em execução", "ok": "Sucesso"}
COLS_EXEC = ["Data", "VerificadoEm", "Servidor", "Selecao", "TotalTasks", "Problemas", "Falhas", "NaoRodaram", "Puladas", "FalhasSemLog"]
COLS_TASKS = ["Data", "TaskId", "Task", "Tipo", "App", "Stream", "Habilitada", "StatusCodigo", "StatusQMC", "Situacao",
              "Inicio", "Fim", "DuracaoSeg", "RodouHoje", "LogDisponivel", "OrigemLog", "MotivoSemLog", "ArquivoLog",
              "TipoErro", "Causa", "LinhaErro", "Prevencao", "Confianca", "FonteDiagnostico", "MensagensQMC"]
COLS_SOL = ["Data", "TaskId", "Passo", "Solucao"]


def _ts_local(s):
    d = ler_data(s)
    return d.strftime("%Y-%m-%d %H:%M:%S") if d else ""


def _texto_csv(v):
    return re.sub(r"[\r\n\t]+", " ", str(v if v is not None else "")).strip()


def linhas_exportacao(cfg):
    execs, tasks, sols = [], [], []
    for data in sorted(listar_dias(cfg))[-DIAS_EXPORTADOS:]:
        try:
            dia = carregar_dia(cfg, data)
        except Erro:
            continue
        ts = dia.get("tasks") or []
        k = [tipo_task(t) for t in ts]
        execs.append([data, _ts_local(dia.get("generatedAt")), dia.get("server", ""), dia.get("tag", ""), len(ts),
                      sum(1 for x in k if x in ("fail", "notrun", "skip")), k.count("fail"), k.count("notrun"), k.count("skip"),
                      sum(1 for t, x in zip(ts, k) if x == "fail" and not (t.get("log") or {}).get("available"))])
        for t, x in zip(ts, k):
            lg = t.get("log") or {}
            d = t.get("diagnostico") or {}
            tasks.append([data, t.get("id", ""), t.get("name", ""), t.get("tipo") or "Recarga", t.get("app", ""), t.get("stream", ""),
                          "Sim" if t.get("enabled") else "Não", t.get("statusCode", ""), t.get("status", ""), SITUACAO[x],
                          _ts_local(t.get("startTime")), _ts_local(t.get("stopTime")), int((t.get("duration") or 0) / 1000),
                          "Sim" if t.get("ranToday") else "Não", ("Sim" if lg.get("available") else "Não") if x == "fail" else "",
                          lg.get("source", "") if lg.get("available") else "", "" if lg.get("available") or x != "fail" else lg.get("error", "Não foi possível baixar o log"),
                          lg.get("file", ""), d.get("categoria", ""), d.get("causa", ""), d.get("trecho", ""), d.get("prevencao", ""),
                          d.get("confianca", ""), {"Claude": "Claude", "regras": "Regras"}.get(d.get("fonte"), ""), " | ".join(t.get("details") or [])])
            for i, passo in enumerate(d.get("solucao") or [], 1):
                sols.append([data, t.get("id", ""), i, passo])
    return execs, tasks, sols


def _gravar_csv(pasta, nome, cols, linhas):
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(cols)
    for l in linhas:
        w.writerow([_texto_csv(v) for v in l])
    destino = os.path.join(pasta, nome)
    tmp = destino + ".tmp"
    with open(tmp, "w", encoding="utf-8-sig", newline="") as fh:
        fh.write(buf.getvalue())
    os.replace(tmp, destino)  # troca de uma vez: o Qlik nunca lê um arquivo pela metade


def exportar_qlik(cfg):
    """Grava as tabelas CSV na pasta dos relatórios e, se configurada, na pasta de exportação."""
    execs, tasks, sols = linhas_exportacao(cfg)
    destinos = [cfg["pasta"]]
    if (cfg.get("pastaQlik") or "").strip():
        destinos.append(cfg["pastaQlik"].strip())
    feitos = []
    for pasta in destinos:
        try:
            os.makedirs(pasta, exist_ok=True)
            _gravar_csv(pasta, "qlik-monitor-execucoes.csv", COLS_EXEC, execs)
            _gravar_csv(pasta, "qlik-monitor-tasks.csv", COLS_TASKS, tasks)
            _gravar_csv(pasta, "qlik-monitor-solucoes.csv", COLS_SOL, sols)
            feitos.append(pasta)
        except OSError as e:
            msg = "Não consegui gravar os dados para o Qlik em %s: %s" % (pasta, e)
            say(msg)
            registrar_erro(cfg["pasta"], msg)
            if pasta != cfg["pasta"]:
                raise Erro(msg)
    return feitos


def listar_dias(cfg):
    ds = []
    for f in glob.glob(os.path.join(cfg["pasta"], "qlik-monitor-*.json")):
        d = os.path.basename(f)[len("qlik-monitor-"):-len(".json")]
        if DATA_RE.match(d):
            ds.append(d)
    return sorted(ds, reverse=True)


def carregar_dia(cfg, data):
    if not DATA_RE.match(data or ""):
        raise Erro("data inválida")
    try:
        with open(os.path.join(cfg["pasta"], "qlik-monitor-%s.json" % data), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        raise Erro("não há verificação salva nesse dia")


def anexar(cfg, data, task_id, b):
    txt = limitar_log(decodificar_log(b))
    cred = carregar_cred() or {}
    chave = cred.get("apiKey", "")
    if not task_id:
        return diagnosticar(chave, None, txt), None
    dia = carregar_dia(cfg, data)
    for t in dia["tasks"]:
        if t.get("id") == task_id:
            destino = os.path.join(cfg["pasta"], "logs", dia["date"], nome_arquivo(t["name"]) + " (anexado).log")
            os.makedirs(os.path.dirname(destino), exist_ok=True)
            with open(destino, "wb") as fh:
                fh.write(b)
            t["log"] = {"available": True, "text": txt, "source": "anexado manualmente", "file": destino}
            t["diagnostico"] = diagnosticar(chave, t, txt)
            salvar_dia(cfg, dia)
            return t["diagnostico"], dia
    raise Erro("task não encontrada nesse dia")


def sem_texto(dia):
    c = dict(dia)
    c["tasks"] = []
    for t in dia["tasks"]:
        t = dict(t)
        t["log"] = {k: v for k, v in (t.get("log") or {}).items() if k != "text"}
        c["tasks"].append(t)
    return c


# ======================================================================
# Relatório HTML (abre no navegador, funciona offline)
# ======================================================================

E = lambda s: html.escape(str(s if s is not None else ""), quote=True)
CSS_REL = """:root{color-scheme:light dark;--bg:light-dark(#d5dbe0,#16191c);--panel:light-dark(#fff,#1f2327);--ink:light-dark(#0b0c0d,#eef1f3);--mute:light-dark(#4a5560,#9aa4ad);--line:light-dark(#b6bfc7,#30363c);--red:#e8251a;--redbg:light-dark(#fde7e5,#3a1714);--amb:light-dark(#9a5b00,#f2b13c);--ambbg:light-dark(#fff3dc,#33270f)}
*{box-sizing:border-box;min-width:0}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,sans-serif}
h1,h3{line-height:1.1;margin:0}.wrap{max-width:1240px;margin:0 auto;padding:0 20px}
.top{background:var(--ink);color:var(--panel)}.top .wrap{padding-block:18px}.top h1{font-size:30px}.top p{margin:4px 0 0;opacity:.75;font-size:14px}
.board{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,3fr);gap:20px;padding-block:24px}@media(max-width:900px){.board{grid-template-columns:minmax(0,1fr)}}
.ro{background:var(--panel);border-radius:10px;padding:24px;align-self:start}.big{font:700 110px/.9 "Segoe UI",sans-serif;margin:6px 0}.big.bad{color:var(--red)}
.verdict{font-size:22px;font-weight:600;line-height:1.2;margin-bottom:18px}
.counts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1px;background:var(--line);border:1px solid var(--line);border-radius:8px;overflow:hidden}
.counts div{background:var(--panel);padding:12px 14px}.counts b{display:block;font-size:28px;line-height:1.1}.counts span{font-size:13px;color:var(--mute)}
.note{font-size:13px;color:var(--mute)}.list{display:flex;flex-direction:column;gap:8px}
.task{background:var(--panel);border-radius:8px;border-left:6px solid var(--line)}.task.fail{border-left-color:var(--red)}.task.notrun,.task.skip{border-left-color:var(--amb)}.task.ok{border-left-color:var(--ink)}
.task>summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 14px;padding:12px 16px}.task>summary::-webkit-details-marker{display:none}
.tn{font-weight:600}.tm{font-size:13px;color:var(--mute)}.badge{font-size:13px;font-weight:600;padding:3px 10px;border-radius:20px;align-self:start;white-space:nowrap;border:1px solid var(--line)}
.fail .badge{background:var(--red);color:#fff;border-color:var(--red)}.notrun .badge,.skip .badge{background:var(--ambbg);color:var(--amb);border-color:transparent}
.tb{padding:0 16px 16px;display:flex;flex-direction:column;gap:12px}.msgs{margin:0;padding-left:18px;font-size:14px}
.warn{background:var(--ambbg);border-radius:6px;padding:10px 14px;font-size:14px}.warn b{color:var(--amb)}.err{background:var(--redbg);border-radius:8px;padding:16px 18px}
.diag{border:1.5px solid var(--line);border-radius:8px;padding:14px 16px}.diag h3{font-size:17px;margin-bottom:6px}.diag h3 small{font-weight:400;font-size:13px;color:var(--mute)}.diag p{margin:4px 0}.diag ol{margin:6px 0;padding-left:20px}
pre{font:12px/1.5 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:6px 0}.diag pre{background:var(--redbg);padding:8px 10px;border-radius:6px}
.lv{max-height:420px;overflow:auto;background:var(--bg);border-radius:6px;padding:10px;white-space:pre}details.log>summary{cursor:pointer;font-size:14px;font-weight:600}code{font:13px Consolas,monospace}
.fbar{background:var(--panel);border-radius:8px;padding:12px 14px;display:flex;flex-direction:column;gap:10px}.frow{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.frow>small{flex:0 0 100%;color:var(--mute);font-size:13px}.fchip{font:500 13.5px "Segoe UI",sans-serif;min-height:34px;padding:0 12px;border-radius:18px;border:1.5px solid var(--line);background:transparent;color:var(--ink);cursor:pointer}
.fchip span{color:var(--mute);font-weight:600}.fchip.on{background:var(--ink);border-color:var(--ink);color:var(--panel)}.fchip.on span{color:var(--panel)}
.fbar input{font:15px "Segoe UI",sans-serif;flex:1 1 220px;padding:8px 12px;border:1.5px solid var(--line);border-radius:6px;background:var(--panel);color:var(--ink)}
.brk{margin-top:16px}.brk h3{font-size:15px;margin-bottom:8px}.brk div{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 10px;padding:4px 0;font-size:14px}.brk i{grid-column:1/-1;height:6px;border-radius:3px;background:var(--red)}
.vazio{background:var(--panel);border-radius:8px;padding:24px;text-align:center;color:var(--mute)}"""


def _pagina(titulo, sub, corpo):
    return ('<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>%s</title><style>%s</style></head><body><header class="top"><div class="wrap"><h1>%s</h1><p>%s</p></div></header>%s</body></html>'
            % (E(titulo), CSS_REL, E(titulo), E(sub), corpo))


def _diag_html(d):
    if not d:
        return ""
    fonte = "análise do Claude" if d.get("fonte") == "Claude" else "diagnóstico por regras"
    s = '<div class="diag"><h3>%s <small>%s%s</small></h3><p>%s</p>' % (E(d.get("categoria")), fonte, (" · confiança " + E(d["confianca"])) if d.get("confianca") else "", E(d.get("causa")))
    if d.get("trecho"):
        s += "<pre>%s</pre>" % E(d["trecho"])
    if d.get("solucao"):
        s += "<p><b>Como resolver</b></p><ol>%s</ol>" % "".join("<li>%s</li>" % E(x) for x in d["solucao"])
    if d.get("prevencao"):
        s += "<p><b>Para não repetir:</b> %s</p>" % E(d["prevencao"])
    return s + "</div>"


def _fmt_t(s):
    d = ler_data(s)
    return d.strftime("%d/%m %H:%M") if d else "—"


def _fmt_dur(ms):
    s = int((ms or 0) / 1000)
    if s <= 0:
        return ""
    return "%d s" % s if s < 60 else "%d min %02d s" % (s // 60, s % 60)


def _data_br(d):
    try:
        return datetime.strptime(d, "%Y-%m-%d").strftime("%d/%m/%Y")
    except ValueError:
        return d


def relatorio_dia(dia):
    ordem = {"fail": 0, "notrun": 1, "skip": 2, "run": 3, "ok": 4}
    rot = {"fail": "Falhou", "notrun": "Não rodou hoje", "skip": "Pulada", "run": "Em execução", "ok": "Sucesso"}
    ts = sorted(dia["tasks"], key=lambda t: (ordem[tipo_task(t)], t.get("name", "").lower()))
    n = {k: 0 for k in ordem}
    for t in ts:
        n[tipo_task(t)] += 1
    ruins = n["fail"] + n["notrun"] + n["skip"]
    sem_log = sum(1 for t in ts if tipo_task(t) == "fail" and not (t.get("log") or {}).get("available"))
    if not ts:
        veredito = "Nenhuma task atende aos filtros"
    elif ruins:
        veredito = "%d de %d tasks precisam de atenção" % (ruins, len(ts))
    else:
        veredito = "Todas as %d tasks rodaram com sucesso" % len(ts)
    ro = '<section class="ro"><div class="big%s">%s</div><div class="verdict">%s</div><div class="counts">' % (" bad" if ruins else "", ruins if ruins else "✓", E(veredito))
    for k, l in (("fail", "Falharam"), ("ok", "Sucesso"), ("notrun", "Não rodaram hoje"), ("skip", "Puladas")):
        ro += '<div><b%s>%d</b><span>%s</span></div>' % (' style="color:var(--red)"' if k == "fail" and n[k] else "", n[k], l)
    ro += '<div style="grid-column:1/-1"><b style="font-size:18px">%s</b><span>Para anexar um log: abra o Monitor e use “Anexar log” no cartão da task.</span></div></div>' % (
        "%d falha(s) sem log" % sem_log if sem_log else "Logs de todas as falhas disponíveis")
    cats = {}
    for t in ts:
        c = (t.get("diagnostico") or {}).get("categoria")
        if c and tipo_task(t) in ("fail", "notrun", "skip"):
            cats[c] = cats.get(c, 0) + 1
    cats = sorted(cats.items(), key=lambda x: (-x[1], x[0]))
    if cats:
        ro += '<div class="brk"><h3>Erros por tipo</h3>%s</div>' % "".join(
            '<div><span>%s</span><b>%d</b><i style="width:%d%%"></i></div>' % (E(c), m, m * 100 // cats[0][1]) for c, m in cats)
    ro += '<p class="note">Este relatório e o JSON do dia ficam na pasta de saída.</p></section>'
    itens = []
    for t in ts:
        k = tipo_task(t)
        lg = t.get("log") or {}
        meta = ("%s · " % E(t["tipo"]) if t.get("tipo") and t["tipo"] != "Recarga" else "") + E(t.get("app") or "—") + \
               (" · " + E(t["stream"]) if t.get("stream") else "") + " · início " + _fmt_t(t.get("startTime")) + \
               (" · " + _fmt_dur(t.get("duration")) if _fmt_dur(t.get("duration")) else "")
        corpo = ""
        if t.get("details"):
            corpo += '<ul class="msgs">%s</ul>' % "".join("<li>%s</li>" % E(m) for m in t["details"])
        tem_log = k == "fail" and lg.get("available") and lg.get("text")
        if tem_log:
            origem = "Log anexado manualmente" if lg.get("source") == "anexado manualmente" else "Log baixado via " + E(lg.get("source"))
            corpo += '<p class="note" style="margin:0">%s · <code>%s</code></p>' % (origem, E(lg.get("file")))
        elif k == "fail":
            erro = lg.get("error") or "Não foi possível baixar o log."
            corpo += '<div class="warn"><b>Log indisponível.</b> %s%s O diagnóstico usa só as mensagens da QMC. Para anexar o log manualmente, use “Anexar log” no Monitor.</div>' % (E(erro), "" if erro.endswith(".") else ".")
        if t.get("diagnostico"):
            corpo += _diag_html(t["diagnostico"])
        else:
            corpo += '<p class="note" style="margin:0">Status na QMC: %s</p>' % E(t.get("status"))
        if tem_log:
            txt = lg["text"]
            corpo += '<details class="log"><summary>Ver log</summary><pre class="lv">%s</pre></details>' % E(txt if len(txt) <= 60000 else "...\n" + txt[-60000:])
        cat_t = (t.get("diagnostico") or {}).get("categoria", "")
        busca = " ".join([t.get("name", ""), t.get("app", ""), t.get("stream", ""), cat_t] + list(t.get("details") or [])).lower()
        itens.append('<details class="task %s" data-k="%s" data-c="%s" data-q="%s"%s><summary><span class="tn">%s</span><span class="badge">%s</span><span class="tm">%s</span></summary><div class="tb">%s</div></details>'
                     % (k, k, E(cat_t), E(busca), " open" if k == "fail" else "", E(t.get("name")), rot[k], meta, corpo))
    sub = "Tasks: %s · %s · gerado em %s" % (dia.get("tag", ""), dia.get("server", ""), _fmt_t(dia.get("generatedAt")))
    kcount = [(k, n[k]) for k in ("fail", "notrun", "skip", "run", "ok") if n[k]]
    fbar = ""
    if ts:
        fbar = ('<div class="fbar"><div class="frow"><input id="fq" placeholder="Buscar task, app, erro ou mensagem"><small id="fc" style="flex:0 0 auto"></small></div>'
                '<div class="frow"><small>Status</small>%s</div>%s</div>') % (
            "".join('<button class="fchip" data-t="k" data-v="%s">%s <span>%d</span></button>' % (k, rot[k], m) for k, m in kcount),
            ('<div class="frow"><small>Tipo de erro</small>%s</div>' % "".join(
                '<button class="fchip" data-t="c" data-v="%s">%s <span>%d</span></button>' % (E(c), E(c), m) for c, m in cats)) if cats else "")
    script = """<script>
(function(){var sel={k:{},c:{}};var q=document.getElementById('fq');var tasks=[].slice.call(document.querySelectorAll('.task'));
function vazio(o){for(var x in o)return false;return true}
function aplica(){var t=(q.value||'').toLowerCase().trim(),n=0;tasks.forEach(function(e){var ok=(vazio(sel.k)||sel.k[e.dataset.k])&&(vazio(sel.c)||sel.c[e.dataset.c])&&(!t||e.dataset.q.indexOf(t)>=0);e.style.display=ok?'':'none';if(ok)n++});
document.getElementById('fc').textContent=n===tasks.length?tasks.length+' tasks':n+' de '+tasks.length+' tasks';document.getElementById('nada').style.display=n?'none':''}
document.querySelectorAll('.fchip').forEach(function(b){b.onclick=function(){var s=sel[b.dataset.t],v=b.dataset.v;if(s[v])delete s[v];else s[v]=1;b.classList.toggle('on');aplica()}});
q.oninput=aplica;aplica()})();
</script>""" if ts else ""
    lista = '<section class="list">%s%s<div class="vazio" id="nada" style="display:none">Nenhuma task com esses filtros.</div></section>' % (fbar, "".join(itens))
    return _pagina("Cargas Qlik · " + _data_br(dia["date"]), sub, '<main class="wrap board">%s%s</main>%s' % (ro, lista, script))


def relatorio_erro(msg, cfg):
    sub = ("Tasks: %s · %s" % (descrever_filtro(cfg["filtro"]), cfg["servidor"])) if cfg else ""
    pasta = cfg["pasta"] if cfg else ""
    corpo = ('<main class="wrap" style="padding-block:24px"><div class="ro"><div class="big bad">!</div><div class="verdict">A verificação de hoje não conseguiu rodar</div>'
             '<div class="err"><b>Motivo:</b> %s</div><p class="note">Abra o Monitor e clique em “Verificar agora” para tentar de novo. Os erros ficam em <code>%s</code>.</p></div></main>'
             % (E(msg), E(os.path.join(pasta, "erros.log") if pasta else "erros.log")))
    return _pagina("Cargas Qlik · " + _data_br(hoje()), sub, corpo)


# ======================================================================
# Agendamento no Windows
# ======================================================================

NOME_AGENDA = "Qlik Monitor"


def _comando_auto():
    if CONGELADO:
        return os.path.abspath(sys.executable), None
    pyw = sys.executable
    if WINDOWS and os.path.basename(pyw).lower() == "python.exe":
        alt = os.path.join(os.path.dirname(pyw), "pythonw.exe")
        if os.path.exists(alt):
            pyw = alt
    return pyw, os.path.abspath(__file__)


def criar_agenda(hora):
    pyw, script = _comando_auto()
    tr = ('"%s" "%s" --auto' % (pyw, script)) if script else ('"%s" --auto' % pyw)
    r = oculto(["schtasks", "/Create", "/F", "/TN", NOME_AGENDA, "/SC", "DAILY", "/ST", hora, "/TR", tr])
    if r.returncode != 0:
        raise Erro("não consegui criar o agendamento: %s" % (r.stdout + r.stderr).strip())
    ps = ("$t=Get-ScheduledTask -TaskName '%s'; $t.Settings.StartWhenAvailable=$true; $t.Settings.DisallowStartIfOnBatteries=$false; "
          "$t.Settings.StopIfGoingOnBatteries=$false; Set-ScheduledTask -InputObject $t | Out-Null") % NOME_AGENDA
    oculto(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])


def remover_agenda(nome=NOME_AGENDA):
    r = oculto(["schtasks", "/Delete", "/F", "/TN", nome])
    if r.returncode != 0:
        raise Erro("não consegui remover: %s" % (r.stdout + r.stderr).strip())


def consultar_agenda(nome=NOME_AGENDA):
    if not WINDOWS:
        return {"existe": False}
    ps = ("$t=Get-ScheduledTask -TaskName '%s' -ErrorAction SilentlyContinue\n"
          "if(-not $t){ '{\"existe\":false}'; exit }\n"
          "$i=$t|Get-ScheduledTaskInfo\n"
          "$f={param($d) if($d -and $d.Year -gt 2000){$d.ToString('dd/MM/yyyy HH:mm')}else{''}}\n"
          "[pscustomobject]@{existe=$true; hora=([datetime]$t.Triggers[0].StartBoundary).ToString('HH:mm'); proxima=(& $f $i.NextRunTime); "
          "ultima=(& $f $i.LastRunTime); args=[string]$t.Actions[0].Arguments + ' ' + [string]$t.Actions[0].Execute} | ConvertTo-Json -Compress") % nome.replace("'", "''")
    r = oculto(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
    try:
        res = json.loads(r.stdout.strip())
    except ValueError:
        return {"existe": False}
    if "args" in res:
        alvo = os.path.abspath(sys.executable if CONGELADO else __file__).lower()
        res["outroLocal"] = alvo not in res.pop("args").lower()
    return res



# ======================================================================
# E-mail (SMTP) — o próprio app manda o relatório
# ======================================================================

def normalizar_email(e):
    base = {"ativo": False, "servidor": "", "porta": 587, "seguranca": "starttls", "usuario": "", "remetente": "",
            "destinatarios": "", "quando": "problemas", "noManual": False, "anexar": True, "validarCertificado": True}
    if isinstance(e, dict):
        base.update({k: v for k, v in e.items() if k in base and v is not None})
    try:
        base["porta"] = int(base["porta"])
    except (TypeError, ValueError):
        base["porta"] = 587
    if base["seguranca"] not in ("starttls", "ssl", "nenhuma"):
        base["seguranca"] = "starttls"
    if base["quando"] not in ("problemas", "sempre"):
        base["quando"] = "problemas"
    for k in ("servidor", "usuario", "remetente", "destinatarios"):
        base[k] = str(base[k] or "").strip()
    for k in ("ativo", "noManual", "anexar", "validarCertificado"):
        base[k] = bool(base[k])
    return base


def lista_emails(s):
    return [x for x in re.split(r"[;,\s]+", s or "") if "@" in x]


def validar_email_cfg(e):
    if not e["servidor"]:
        raise Erro("informe o servidor SMTP")
    if not lista_emails(e["destinatarios"]):
        raise Erro("informe pelo menos um destinatário")
    if not (e["remetente"] or e["usuario"]):
        raise Erro("informe o remetente")


def nome_ehlo():
    """Nome do computador para o EHLO só com letras, números, ponto e hífen.

    No Windows o nome completo às vezes vem com caracteres que servidores como o Gmail
    recusam, e o servidor encerra a conexão sem explicar.
    """
    bruto = socket.gethostname() or ""
    try:
        bruto = bruto.encode("ascii", "ignore").decode()
    except Exception:
        bruto = ""
    nome = re.sub(r"[^A-Za-z0-9.-]", "", bruto).strip(".-")
    return nome[:63] or "qlik-monitor"


def enviar_email(cfg, assunto, html_corpo, texto, anexos=()):
    """Envia pelo SMTP configurado. anexos: [(nome, bytes, 'tipo/subtipo')]."""
    e = cfg["email"]
    validar_email_cfg(e)
    senha = (carregar_cred() or {}).get("smtpPass", "")
    msg = EmailMessage()
    msg["Subject"] = assunto
    msg["From"] = e["remetente"] or e["usuario"]
    msg["To"] = ", ".join(lista_emails(e["destinatarios"]))
    msg["Date"] = email.utils.formatdate(localtime=True)
    msg["Message-ID"] = email.utils.make_msgid(domain="qlik-monitor")
    msg.set_content(texto)
    msg.add_alternative(html_corpo, subtype="html")
    for nome, dados, tipo in anexos:
        principal, _, sub = tipo.partition("/")
        msg.add_attachment(dados, maintype=principal, subtype=sub, filename=nome)
    ctx = ssl.create_default_context() if e["validarCertificado"] else ssl._create_unverified_context()
    nome = nome_ehlo()
    etapa = ["conexão"]
    ultima = [""]

    def autenticar(srv, usuario, senha_):
        """Faz o login com um único método.

        O smtplib tenta vários métodos em sequência. O Gmail fecha a conexão depois de uma
        senha recusada, e a segunda tentativa escondia a mensagem real ("senha não aceita").
        """
        if not srv.has_extn("auth"):
            raise Erro("o servidor de e-mail não pede login nesta porta; deixe usuário e senha em branco ou confira a segurança")
        metodos = (srv.esmtp_features.get("auth") or "").upper().split()
        srv.user, srv.password = usuario, senha_
        try:
            if "PLAIN" in metodos:
                srv.auth("PLAIN", srv.auth_plain)
            elif "LOGIN" in metodos:
                srv.auth("LOGIN", srv.auth_login, initial_response_ok=False)
            else:
                srv.login(usuario, senha_)
        except UnicodeEncodeError:
            raise Erro("a senha ou o usuário do e-mail têm caracteres especiais (acentos) que o login SMTP não aceita")

    def apresentar(srv):
        etapa[0] = "apresentação (EHLO %s)" % nome
        cod, resp = srv.ehlo()
        ultima[0] = "%s %s" % (cod, resp.decode("utf-8", "replace").strip())
        if cod != 250:
            raise Erro("o servidor de e-mail recusou a apresentação do computador: %s" % ultima[0])

    try:
        if e["seguranca"] == "ssl":
            srv = smtplib.SMTP_SSL(e["servidor"], e["porta"], local_hostname=nome, timeout=30, context=ctx)
        else:
            srv = smtplib.SMTP(e["servidor"], e["porta"], local_hostname=nome, timeout=30)
        with srv:
            apresentar(srv)
            if e["seguranca"] == "starttls":
                etapa[0] = "STARTTLS"
                srv.starttls(context=ctx)
                apresentar(srv)
            if e["usuario"] and senha:
                etapa[0] = "login"
                autenticar(srv, e["usuario"], senha)
            etapa[0] = "envio da mensagem"
            srv.send_message(msg)
    except Erro:
        raise
    except smtplib.SMTPServerDisconnected:
        raise Erro("o servidor de e-mail %s:%d encerrou a conexão na etapa de %s%s" % (
            e["servidor"], e["porta"], etapa[0], (" (última resposta: %s)" % ultima[0]) if ultima[0] else ""))
    except smtplib.SMTPAuthenticationError as x:
        detalhe = x.smtp_error.decode("utf-8", "replace") if isinstance(x.smtp_error, bytes) else str(x.smtp_error)
        detalhe = re.sub(r"\s+", " ", detalhe).strip()
        dica = ""
        if "gmail" in e["servidor"].lower() or "google" in e["servidor"].lower():
            dica = (". No Gmail/Google Workspace use uma senha de app (myaccount.google.com/apppasswords, "
                    "com a verificação em duas etapas ligada), não a senha normal da conta")
        elif "office365" in e["servidor"].lower() or "outlook" in e["servidor"].lower():
            dica = ". No Microsoft 365 o administrador precisa liberar o “SMTP autenticado” para essa caixa"
        raise Erro("o servidor de e-mail recusou o usuário ou a senha (%s %s)%s" % (x.smtp_code, detalhe, dica))
    except smtplib.SMTPRecipientsRefused:
        raise Erro("o servidor de e-mail recusou os destinatários: %s" % msg["To"])
    except smtplib.SMTPNotSupportedError as x:
        raise Erro("o servidor de e-mail não aceita essa forma de conexão (%s). Confira o tipo de segurança e a porta" % x)
    except ssl.SSLError as x:
        raise Erro("erro de certificado/TLS com o servidor de e-mail (%s). Confira a porta e o tipo de segurança" % x)
    except (smtplib.SMTPException, OSError) as x:
        raise Erro("não consegui enviar o e-mail por %s:%d (%s)" % (e["servidor"], e["porta"], x))


def assunto_dia(dia):
    n = problemas(dia)
    d = _data_br(dia["date"])[:5]
    if not dia["tasks"]:
        return "Cargas Qlik %s: nenhuma task atende aos filtros" % d
    if n == 0:
        return "Cargas Qlik %s: todas as %d tasks rodaram com sucesso" % (d, len(dia["tasks"]))
    return "Cargas Qlik %s: %d task(s) precisam de atenção" % (d, n)


def _email_moldura(titulo, sub, miolo):
    """Layout em tabelas com estilos inline: funciona no Outlook e no Gmail."""
    return ('<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"></head><body style="margin:0;padding:0;background:#eef1f4">'
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef1f4"><tr><td align="center" style="padding:20px 10px">'
            '<table role="presentation" width="680" cellpadding="0" cellspacing="0" style="width:680px;max-width:100%;background:#ffffff;border-collapse:collapse;font-family:Segoe UI,Arial,sans-serif;color:#0b0c0d">'
            '<tr><td style="background:#0b0c0d;color:#ffffff;padding:18px 24px"><div style="font-size:22px;font-weight:600">' + E(titulo) + '</div>'
            '<div style="font-size:13px;color:#c9cfd4;padding-top:4px">' + E(sub) + '</div></td></tr>' + miolo +
            '<tr><td style="padding:16px 24px;font-size:12px;color:#6b7680;border-top:1px solid #dde2e6">Enviado pelo Monitor de cargas Qlik ' + E(VERSAO) + '.</td></tr>'
            '</table></td></tr></table></body></html>')


def email_dia(dia):
    ordem = {"fail": 0, "notrun": 1, "skip": 2, "run": 3, "ok": 4}
    ts = sorted(dia["tasks"], key=lambda t: (ordem[tipo_task(t)], t.get("name", "").lower()))
    n = {k: 0 for k in ordem}
    for t in ts:
        n[tipo_task(t)] += 1
    ruins = n["fail"] + n["notrun"] + n["skip"]
    sem_log = sum(1 for t in ts if tipo_task(t) == "fail" and not (t.get("log") or {}).get("available"))
    cor = "#e8251a" if ruins else "#11663d"
    if not ts:
        veredito = "Nenhuma task atende aos filtros"
    elif ruins:
        veredito = "%d de %d tasks precisam de atenção" % (ruins, len(ts))
    else:
        veredito = "Todas as %d tasks rodaram com sucesso" % len(ts)
    m = ('<tr><td style="padding:22px 24px 8px"><table role="presentation" cellpadding="0" cellspacing="0"><tr>'
         '<td style="font-size:54px;font-weight:700;color:%s;padding-right:16px;line-height:1">%s</td>'
         '<td style="font-size:19px;font-weight:600;vertical-align:middle">%s</td></tr></table></td></tr>') % (cor, ruins if ruins else "&#10003;", E(veredito))
    celulas = "".join('<td width="25%%" style="padding:10px 12px;border:1px solid #dde2e6"><div style="font-size:24px;font-weight:700;color:%s">%d</div>'
                      '<div style="font-size:12px;color:#4a5560">%s</div></td>' % ("#e8251a" if k == "fail" and n[k] else "#0b0c0d", n[k], l)
                      for k, l in (("fail", "Falharam"), ("ok", "Sucesso"), ("notrun", "Não rodaram hoje"), ("skip", "Puladas")))
    m += '<tr><td style="padding:8px 24px 6px"><table role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="border-collapse:collapse"><tr>%s</tr></table></td></tr>' % celulas
    if sem_log:
        m += '<tr><td style="padding:4px 24px;font-size:13px;color:#9a5b00">%d falha(s) sem log: o diagnóstico usa só as mensagens da QMC.</td></tr>' % sem_log
    for t in ts:
        k = tipo_task(t)
        if k not in ("fail", "notrun", "skip"):
            continue
        d = t.get("diagnostico") or {}
        lg = t.get("log") or {}
        borda, rot = {"fail": ("#e8251a", "FALHOU"), "notrun": ("#b87a00", "NÃO RODOU HOJE"), "skip": ("#b87a00", "PULADA")}[k]
        meta = E(t.get("app") or "—") + (" · " + E(t["stream"]) if t.get("stream") else "") + " · início " + _fmt_t(t.get("startTime"))
        corpo = ('<div style="font-size:16px;font-weight:600">%s <span style="font-size:11px;font-weight:700;color:#ffffff;background:%s;padding:2px 8px">%s</span></div>'
                 '<div style="font-size:12px;color:#4a5560;padding:2px 0 8px">%s</div>') % (E(t.get("name")), borda, rot, meta)
        if k == "fail" and not lg.get("available"):
            corpo += '<div style="background:#fff3dc;padding:8px 10px;font-size:13px;margin-bottom:8px"><b style="color:#9a5b00">Log indisponível.</b> %s</div>' % E(lg.get("error") or "")
        if d:
            corpo += '<div style="font-size:14px;font-weight:600">%s <span style="font-weight:400;color:#6b7680;font-size:12px">(%s)</span></div>' % (
                E(d.get("categoria")), "análise do Claude" if d.get("fonte") == "Claude" else "diagnóstico por regras")
            corpo += '<div style="font-size:14px;padding:4px 0">%s</div>' % E(d.get("causa"))
            if d.get("trecho"):
                corpo += '<div style="font-family:Consolas,monospace;font-size:12px;background:#fde7e5;padding:8px 10px;word-break:break-all">%s</div>' % E(d["trecho"])
            if d.get("solucao"):
                corpo += '<div style="font-size:14px;font-weight:600;padding-top:8px">Como resolver</div><ol style="margin:4px 0 0 18px;padding:0;font-size:14px">%s</ol>' % "".join(
                    '<li style="padding:2px 0">%s</li>' % E(x) for x in d["solucao"])
        m += ('<tr><td style="padding:10px 24px"><table role="presentation" width="100%%" cellpadding="0" cellspacing="0"><tr>'
              '<td style="border-left:5px solid %s;padding:10px 14px;background:#fafbfc">%s</td></tr></table></td></tr>') % (borda, corpo)
    ok = [t.get("name", "") for t in ts if tipo_task(t) in ("ok", "run")]
    if ok:
        m += '<tr><td style="padding:10px 24px;font-size:13px;color:#4a5560"><b style="color:#0b0c0d">Rodaram normalmente (%d):</b> %s</td></tr>' % (len(ok), E(", ".join(ok)))
    m += '<tr><td style="padding:6px 24px 14px;font-size:13px;color:#4a5560">O relatório completo, com filtros e os logs, vai em anexo (abra no navegador).</td></tr>'
    sub = "Tasks: %s · %s · verificado em %s" % (dia.get("tag", ""), dia.get("server", ""), _fmt_t(dia.get("generatedAt")))
    html_ = _email_moldura("Cargas Qlik · " + _data_br(dia["date"]), sub, m)
    linhas_ = [assunto_dia(dia), sub, ""]
    for t in ts:
        k = tipo_task(t)
        if k in ("fail", "notrun", "skip"):
            d = t.get("diagnostico") or {}
            linhas_ += ["* %s — %s — %s" % (t.get("name"), ROTULO[k], d.get("categoria", "")), "  " + d.get("causa", "")]
            if d.get("trecho"):
                linhas_.append("  Linha do erro: " + d["trecho"])
            linhas_ += ["  %d. %s" % (i, x) for i, x in enumerate(d.get("solucao") or [], 1)] + [""]
    if ok:
        linhas_ += ["Rodaram normalmente (%d): %s" % (len(ok), ", ".join(ok))]
    return html_, "\n".join(linhas_)


def enviar_relatorio(cfg, dia, forcar=False):
    """Manda o relatório do dia. Sem forcar, respeita a regra 'quando enviar'. Devolve o motivo de não enviar, ou ''."""
    e = cfg.get("email") or {}
    if not forcar and not e.get("ativo"):
        return "envio por e-mail desligado"
    if not forcar and e.get("quando") == "problemas" and problemas(dia) == 0:
        return "nenhuma task com problema (o envio está configurado só para quando houver problema)"
    html_, texto = email_dia(dia)
    anexos = []
    rel = os.path.join(cfg["pasta"], "relatorio-%s.html" % dia["date"])
    if e.get("anexar", True) and os.path.exists(rel):
        with open(rel, "rb") as fh:
            anexos.append(("relatorio-cargas-qlik-%s.html" % dia["date"], fh.read(), "text/html"))
    enviar_email(cfg, assunto_dia(dia), html_, texto, anexos)
    say("Relatório enviado por e-mail para %s." % ", ".join(lista_emails(e.get("destinatarios"))))
    return ""


def enviar_falha(cfg, motivo):
    e = (cfg or {}).get("email") or {}
    if not e.get("ativo"):
        return
    miolo = ('<tr><td style="padding:22px 24px"><div style="font-size:19px;font-weight:600;color:#e8251a">A verificação de hoje não conseguiu rodar</div>'
             '<div style="font-size:14px;padding-top:8px"><b>Motivo:</b> %s</div>'
             '<div style="font-size:13px;color:#4a5560;padding-top:10px">Abra o Monitor de cargas e clique em “Verificar agora” para tentar de novo.</div></td></tr>') % E(motivo)
    sub = "Tasks: %s · %s" % (descrever_filtro(cfg["filtro"]), cfg["servidor"])
    enviar_email(cfg, "Cargas Qlik %s: a verificação não conseguiu rodar" % datetime.now().strftime("%d/%m"),
                 _email_moldura("Cargas Qlik · " + datetime.now().strftime("%d/%m/%Y"), sub, miolo),
                 "A verificação de hoje não conseguiu rodar.\nMotivo: %s" % motivo)


def email_teste(cfg):
    miolo = ('<tr><td style="padding:22px 24px"><div style="font-size:19px;font-weight:600;color:#11663d">O envio de e-mail está funcionando</div>'
             '<div style="font-size:14px;padding-top:8px">Este é um e-mail de teste. O relatório diário vai chegar neste formato, '
             'com as tasks que precisam de atenção, a causa provável e os passos para resolver.</div></td></tr>')
    enviar_email(cfg, "Monitor de cargas Qlik: e-mail de teste", _email_moldura("Teste do Monitor de cargas", cfg["servidor"], miolo),
                 "O envio de e-mail do Monitor de cargas Qlik está funcionando.")


# ======================================================================
# Atualização automática pelas releases do GitHub
# ======================================================================

def normalizar_atualizacao(a):
    base = {"verificarAoAbrir": True, "automatica": False}
    if isinstance(a, dict):
        base.update({k: bool(v) for k, v in a.items() if k in base})
    return base


def versao_tupla(v):
    nums = re.findall(r"\d+", v or "")[:4]
    return tuple(int(x) for x in nums) + (0,) * (4 - len(nums))


def arquivo_atual():
    return os.path.abspath(sys.executable if CONGELADO else __file__)


def nome_asset():
    return "QlikMonitor.exe" if CONGELADO else "qlik_monitor.pyw"


def _get_url(url, timeout, limite=None):
    req = urllib.request.Request(url, headers={"User-Agent": "QlikMonitor/" + VERSAO, "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        partes, total, prazo = [], 0, time.time() + timeout * 3
        while True:
            b = r.read(65536)
            if not b:
                break
            partes.append(b)
            total += len(b)
            if (limite and total > limite) or time.time() > prazo:
                raise Erro("download interrompido (grande ou lento demais)")
        return b"".join(partes)


def checar_atualizacao():
    """Consulta a release mais nova. Devolve {'disponivel': bool, ...} sem nunca travar o app."""
    try:
        rel = json.loads(_get_url("https://api.github.com/repos/%s/releases/latest" % REPO_GITHUB, 8).decode("utf-8"))
    except urllib.error.HTTPError as x:
        if x.code == 404:
            return {"disponivel": False, "atual": VERSAO, "semRelease": True}
        return {"disponivel": False, "atual": VERSAO, "erro": "o GitHub respondeu HTTP %d" % x.code}
    except Exception as x:
        return {"disponivel": False, "atual": VERSAO, "erro": "não consegui consultar o GitHub (%s)" % x}
    nova = (rel.get("tag_name") or "").lstrip("vV")
    asset = next((a for a in rel.get("assets") or [] if a.get("name") == nome_asset()), None)
    info = {"disponivel": False, "atual": VERSAO, "nova": nova, "notas": (rel.get("body") or "")[:4000],
            "pagina": rel.get("html_url") or "https://github.com/%s/releases" % REPO_GITHUB}
    if versao_tupla(nova) > versao_tupla(VERSAO) and asset:
        info.update({"disponivel": True, "url": asset.get("browser_download_url"), "tamanho": asset.get("size", 0)})
    return info


def aplicar_atualizacao(info, args_reabrir=()):
    """Baixa a versão nova, confere o arquivo, troca o atual (guardando o anterior) e abre a nova."""
    if not info.get("disponivel") or not str(info.get("url", "")).startswith("https://"):
        raise Erro("não há atualização disponível")
    try:
        dados = _get_url(info["url"], 60, limite=300 * 1024 * 1024)
    except Erro:
        raise
    except Exception as x:
        raise Erro("não consegui baixar a versão nova (%s)" % x)
    atual = arquivo_atual()
    pasta = os.path.dirname(atual)
    if CONGELADO:
        if dados[:2] != b"MZ" or len(dados) < 1024 * 1024:
            raise Erro("o arquivo baixado não é um executável válido")
    else:
        try:
            texto = dados.decode("utf-8")
            compile(texto, "qlik_monitor.pyw", "exec")
        except (UnicodeDecodeError, SyntaxError) as x:
            raise Erro("o arquivo baixado está corrompido (%s)" % x)
        m = re.search(r'^VERSAO = "([^"]+)"', texto, re.M)
        if not m or versao_tupla(m.group(1)) != versao_tupla(info["nova"]):
            raise Erro("a versão dentro do arquivo baixado não confere com a release")
    novo = os.path.join(pasta, "." + os.path.basename(atual) + ".novo")
    try:
        with open(novo, "wb") as fh:
            fh.write(dados)
    except OSError as x:
        raise Erro("não consegui gravar na pasta do programa (%s). Ela precisa permitir escrita" % x)
    anterior = atual + ".anterior"
    try:
        if os.path.exists(anterior):
            os.remove(anterior)
        os.replace(atual, anterior)  # no Windows dá para renomear o .exe em uso
        os.replace(novo, atual)
    except OSError as x:
        if not os.path.exists(atual) and os.path.exists(anterior):
            os.replace(anterior, atual)
        raise Erro("não consegui trocar o arquivo do programa (%s)" % x)
    if CONGELADO:
        cmd = [atual] + list(args_reabrir)
    else:
        pyw, _ = _comando_auto()
        cmd = [pyw, atual] + list(args_reabrir)
    subprocess.Popen(cmd, close_fds=True, creationflags=SEM_JANELA if WINDOWS else 0)
    return True


def limpar_atualizacao_antiga():
    """Na versão nova, apaga a cópia anterior do .exe (o .pyw anterior fica como reserva)."""
    if CONGELADO:
        try:
            os.remove(arquivo_atual() + ".anterior")
        except OSError:
            pass

# ======================================================================
# Janela: servidor só em 127.0.0.1 + Edge em modo aplicativo
# ======================================================================

UI_HTML = __UI_HTML__


def abrir_janela(url):
    cands = []
    for env in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            cands += [os.path.join(base, r"Microsoft\Edge\Application\msedge.exe"), os.path.join(base, r"Google\Chrome\Application\chrome.exe")]
    for c in cands:
        if os.path.exists(c):
            try:
                subprocess.Popen([c, "--app=" + url, "--window-size=1320,900", "--no-first-run"])
                return
            except OSError:
                pass
    webbrowser.open(url)


class App:
    def __init__(self, cfg, arquivo=None, erro_auto=""):
        self.lock = threading.Lock()
        self.token = secrets.token_hex(16)
        self.cfg = cfg
        self.prog = {"rodando": False, "linhas": [], "erro": "", "data": ""}
        self.cancelar = threading.Event()
        self.atualizacao = None
        self.sair = False
        self.reexec = {}  # task_id -> {"estado", "nome", "inicio", "linhas", "erro", "resultado"}
        self.ping = time.time()
        self.fechar = 0.0
        self.arquivo = None
        self.erro_auto = erro_auto
        self.cat = None
        self.cat_q = None
        self.donos = None
        if arquivo:
            try:
                with open(arquivo.strip('"\' '), "rb") as fh:
                    self.arquivo = {"nome": os.path.basename(arquivo.strip('"\' ')), "texto": limitar_log(decodificar_log(fh.read()))}
            except OSError:
                pass

    def say(self, msg):
        with self.lock:
            self.prog["linhas"].append(msg)

    def cfg_ok(self):
        with self.lock:
            if not self.cfg:
                raise Erro("configure o endereço da QMC primeiro")
            return json.loads(json.dumps(self.cfg))

    # ---- rotas ----
    def r_estado(self, req, q):
        with self.lock:
            cfg, arq, erro = self.cfg, self.arquivo, self.erro_auto
            self.arquivo, self.erro_auto = None, ""
        st = {"versao": VERSAO, "config": cfg, "arquivo": arq, "erroAuto": erro, "hoje": hoje(), "executavel": CONGELADO}
        c = carregar_cred()
        if c:
            st["usuario"], st["temChave"] = c["user"], bool(c.get("apiKey"))
            st["temSenhaSmtp"] = bool(c.get("smtpPass"))
        if cfg:
            st["dias"] = listar_dias(cfg)
            st["filtroDesc"] = descrever_filtro(cfg["filtro"])
        return st

    def r_dia(self, req, q):
        return sem_texto(carregar_dia(self.cfg_ok(), q.get("data", "")))

    def r_log(self, req, q):
        for t in carregar_dia(self.cfg_ok(), q.get("data", ""))["tasks"]:
            if t.get("id") == q.get("id"):
                return {"texto": (t.get("log") or {}).get("text", "")}
        raise Erro("task não encontrada")

    def r_pergunta(self, req, q):
        for t in carregar_dia(self.cfg_ok(), q.get("data", ""))["tasks"]:
            if t.get("id") == q.get("id"):
                return {"texto": pergunta_chat(t, (t.get("log") or {}).get("text", ""))}
        raise Erro("task não encontrada")

    def r_verificar(self, req, q):
        cfg = self.cfg_ok()
        cred = carregar_cred()
        if not cred:
            raise Erro("cadastre o usuário e a senha do Qlik em Configuração")
        with self.lock:
            if self.prog["rodando"]:
                raise Erro("já existe uma verificação em andamento")
            self.prog = {"rodando": True, "linhas": [], "erro": "", "data": ""}
            self.cancelar.clear()

        def rodar():
            try:
                dia = verificar(cfg, cred, self.cancelar.is_set)
                if cfg["email"].get("ativo") and cfg["email"].get("noManual"):
                    try:
                        motivo = enviar_relatorio(cfg, dia)
                        if motivo:
                            self.say("E-mail não enviado: %s." % motivo)
                    except Erro as x:
                        self.say("Não consegui enviar o e-mail: %s" % x)
                with self.lock:
                    self.prog["data"] = dia["date"]
            except Exception as e:
                msg = str(e) if isinstance(e, Erro) else "erro inesperado: %r" % e
                registrar_erro(cfg["pasta"], msg)
                with self.lock:
                    self.prog["erro"] = msg
            finally:
                with self.lock:
                    self.prog["rodando"] = False
        threading.Thread(target=rodar, daemon=True).start()
        return "ok"

    def r_cancelar(self, req, q):
        self.cancelar.set()
        self.say("Cancelando…")
        return "ok"

    def r_progresso(self, req, q):
        with self.lock:
            return dict(self.prog, linhas=list(self.prog["linhas"]))

    def _qlik(self):
        cfg = self.cfg_ok()
        cred = carregar_cred()
        if not cred:
            raise Erro("cadastre o usuário e a senha do Qlik primeiro")
        q = Qlik(cfg["servidor"], cred["user"], cred["pass"])
        modo = q.login()
        return cfg, q, modo

    def r_testar(self, req, q):
        cfg, ql, modo = self._qlik()
        return {"modo": modo, "tasks": len(ql.selecionar(cfg["filtro"]))}

    def r_catalogo(self, req, q):
        _, ql, _ = self._qlik()
        cat, bruto = ql.catalogo()
        with self.lock:
            self.cat, self.cat_q, self.donos = bruto, ql, None
        return cat

    def r_previa(self, req, q):
        f = filtro_padrao()
        f.update(req or {})
        validar_filtro(f)
        with self.lock:
            bruto, ql, donos = self.cat, self.cat_q, self.donos
        if bruto is None:
            raise Erro("carregue a lista de tasks do Qlik primeiro")
        if precisa_dono(f) and donos is None:
            try:
                donos = ql.donos_apps()
            except Erro as e:
                raise Erro("não consegui ler os donos dos apps: %s" % e)
            with self.lock:
                self.donos = donos
        return {"ids": [t["id"] for t in bruto if filtro_ok(f, t, donos or {})], "descricao": descrever_filtro(f)}

    def r_config(self, req, q):
        c = salvar_config(dict(req or {}))
        c = carregar_config()
        with self.lock:
            self.cfg = c
        return c

    def r_credencial(self, req, q):
        req = req or {}
        antiga = carregar_cred() or {}
        c = {"user": (req.get("User") or "").strip(), "pass": req.get("Pass") or "", "apiKey": (req.get("ApiKey") or "").strip()}
        if not c["user"]:
            raise Erro("informe o usuário (ex.: DOMINIO\\usuario)")
        if not c["pass"]:
            c["pass"] = antiga.get("pass", "")
        if not c["apiKey"] and not req.get("RemoverChave"):
            c["apiKey"] = antiga.get("apiKey", "")
        if not c["pass"]:
            raise Erro("informe a senha")
        c["smtpPass"] = antiga.get("smtpPass", "")
        salvar_cred(c)
        return {"usuario": c["user"], "temChave": bool(c["apiKey"])}

    def r_anexar(self, req, q):
        req = req or {}
        tid = req.get("ID") or req.get("id") or ""
        try:
            cfg = self.cfg_ok()
        except Erro:
            if tid:
                raise
            cfg = {"pasta": "."}
        if req.get("Base64") or req.get("base64"):
            b = base64.b64decode(req.get("Base64") or req.get("base64"))
        else:
            b = (req.get("Texto") or req.get("texto") or "").encode("utf-8")
        if not b.strip():
            raise Erro("o log está vazio")
        d, dia = anexar(cfg, req.get("Data") or req.get("data") or "", tid, b)
        tarefa = next((t for t in (dia or {}).get("tasks", []) if t.get("id") == tid), None)
        if tarefa is None:
            texto = pergunta_chat(None, limitar_log(decodificar_log(b))).replace(
                "Me ajude a entender a causa e como resolver.\n",
                "Me ajude a entender a causa e como resolver.\n\nPré-diagnóstico automático: %s — %s\n" % (d.get("categoria", ""), d.get("causa", "")), 1)
        else:
            texto = pergunta_chat(tarefa, (tarefa.get("log") or {}).get("text", ""))
        out = {"diag": d, "pergunta": texto}
        if dia:
            out["dia"] = sem_texto(dia)
        return out

    def _nome_antigo(self):
        tag = (self.cfg or {}).get("tag") or ""
        return "Qlik Monitor - " + tag if tag else ""

    def r_agenda(self, req, q):
        if not self.cfg:
            return {"existe": False}
        a = consultar_agenda()
        if not a.get("existe") and self._nome_antigo():
            a = consultar_agenda(self._nome_antigo())
            if a.get("existe"):
                a["outroLocal"] = True
        return a

    def r_agendar(self, req, q):
        self.cfg_ok()
        hora = (req or {}).get("Hora", "")
        if not re.match(r"^\d{2}:\d{2}$", hora):
            raise Erro("horário inválido")
        criar_agenda(hora)
        if self._nome_antigo() and consultar_agenda(self._nome_antigo()).get("existe"):
            try:
                remover_agenda(self._nome_antigo())
            except Erro:
                pass
        return consultar_agenda()

    def r_desagendar(self, req, q):
        self.cfg_ok()
        for nome in (NOME_AGENDA, self._nome_antigo()):
            if nome and consultar_agenda(nome).get("existe"):
                remover_agenda(nome)
        return {"existe": False}

    def r_abrir(self, req, q):
        if q.get("o") == "claude":
            webbrowser.open("https://claude.ai/new")
            return "ok"
        if q.get("o") == "release":
            pagina = (self.atualizacao or {}).get("pagina") or "https://github.com/%s/releases" % REPO_GITHUB
            if pagina.startswith("https://github.com/"):
                webbrowser.open(pagina)
            return "ok"
        cfg = self.cfg_ok()
        if q.get("o") == "pasta":
            abrir(cfg["pasta"])
        elif q.get("o") == "relatorio":
            if not DATA_RE.match(q.get("data", "")):
                raise Erro("data inválida")
            abrir(os.path.join(cfg["pasta"], "relatorio-%s.html" % q["data"]))
        return "ok"

    def r_exportar(self, req, q):
        cfg = self.cfg_ok()
        if not listar_dias(cfg):
            raise Erro("ainda não há verificações salvas para exportar")
        feitos = exportar_qlik(cfg)
        return {"pastas": feitos, "dias": min(len(listar_dias(cfg)), DIAS_EXPORTADOS)}

    def r_email(self, req, q):
        """Salva as configurações de e-mail (a senha vai para o arquivo criptografado)."""
        req = req or {}
        cfg = self.cfg_ok()
        e = normalizar_email(req)
        if e["ativo"]:
            validar_email_cfg(e)
        if req.get("senha") or req.get("removerSenha"):
            cred = carregar_cred()
            if not cred:
                raise Erro("cadastre primeiro o usuário do Qlik (a senha do e-mail fica no mesmo arquivo protegido)")
            cred["smtpPass"] = "" if req.get("removerSenha") else req["senha"]
            salvar_cred(cred)
        cfg["email"] = e
        salvar_config(cfg)
        with self.lock:
            self.cfg = carregar_config()
        return {"email": e, "temSenhaSmtp": bool((carregar_cred() or {}).get("smtpPass"))}

    def r_email_teste(self, req, q):
        cfg = self.cfg_ok()
        email_teste(cfg)
        return {"para": lista_emails(cfg["email"]["destinatarios"])}

    def r_email_enviar(self, req, q):
        cfg = self.cfg_ok()
        dia = carregar_dia(cfg, q.get("data") or "")
        enviar_relatorio(cfg, dia, forcar=True)
        return {"para": lista_emails(cfg["email"]["destinatarios"])}

    def r_atualizacao(self, req, q):
        if self.atualizacao is None or q.get("forcar"):
            info = checar_atualizacao()  # fora do lock: pode levar alguns segundos
            with self.lock:
                self.atualizacao = info
        with self.lock:
            return dict(self.atualizacao)

    def r_atualizar(self, req, q):
        with self.lock:
            if self.prog["rodando"]:
                raise Erro("espere a verificação em andamento terminar")
            info = self.atualizacao
        if not info:
            info = checar_atualizacao()
        aplicar_atualizacao(info)
        with self.lock:
            self.sair = True
        return {"ok": True, "versao": info.get("nova")}

    def r_config_atualizacao(self, req, q):
        cfg = self.cfg_ok()
        cfg["atualizacao"] = normalizar_atualizacao(req or {})
        salvar_config(cfg)
        with self.lock:
            self.cfg = carregar_config()
        return cfg["atualizacao"]

    def r_reexecutar(self, req, q):
        req = req or {}
        cfg = self.cfg_ok()
        cred = carregar_cred()
        if not cred:
            raise Erro("cadastre o usuário e a senha do Qlik em Configuração")
        tid = (req.get("id") or "").strip()
        if not tid:
            raise Erro("task não informada")
        with self.lock:
            atual = self.reexec.get(tid)
            if atual and atual["estado"] == "rodando":
                raise Erro("essa task já está rodando")
            info = {"estado": "rodando", "nome": req.get("nome") or tid, "inicio": datetime.now().astimezone().isoformat(timespec="seconds"),
                    "linhas": [], "erro": "", "resultado": None, "cancelar": threading.Event()}
            self.reexec[tid] = info

        def aviso(msg):
            with self.lock:
                info["linhas"].append(msg)

        def rodar():
            try:
                t = reexecutar_task(cfg, cred, tid, req.get("tipo"), aviso, info["cancelar"].is_set)
                with self.lock:
                    info["resultado"] = {"situacao": SITUACAO[tipo_task(t)], "statusCode": t["statusCode"]}
                    info["estado"] = "fim"
            except Exception as e:
                with self.lock:
                    info["erro"] = str(e) if isinstance(e, Erro) else "erro inesperado: %r" % e
                    info["estado"] = "erro"
                registrar_erro(cfg["pasta"], "rodar novamente %s: %s" % (info["nome"], info["erro"]))
        threading.Thread(target=rodar, daemon=True).start()
        return "ok"

    def r_reexecucoes(self, req, q):
        with self.lock:
            return {tid: {k: (list(v) if k == "linhas" else v) for k, v in i.items() if k != "cancelar"} for tid, i in self.reexec.items()}

    def r_reexec_parar(self, req, q):
        with self.lock:
            i = self.reexec.get((req or {}).get("id") or "")
            if i and i["estado"] == "rodando":
                i["cancelar"].set()
        return "ok"

    def r_reexec_limpar(self, req, q):
        with self.lock:
            self.reexec.pop((req or {}).get("id") or "", None)
        return "ok"

    def r_ping(self, req, q):
        return "ok"

    def r_fechar(self, req, q):
        with self.lock:
            self.fechar = time.time()
        return "ok"

    ROTAS = {"estado": r_estado, "dia": r_dia, "log": r_log, "verificar": r_verificar, "progresso": r_progresso, "testar": r_testar,
             "catalogo": r_catalogo, "previa": r_previa, "config": r_config, "credencial": r_credencial, "anexar": r_anexar,
             "agenda": r_agenda, "pergunta": r_pergunta, "cancelar": r_cancelar, "exportar": r_exportar, "agendar": r_agendar, "desagendar": r_desagendar, "abrir": r_abrir, "ping": r_ping, "fechar": r_fechar,
             "email": r_email, "email-teste": r_email_teste, "email-enviar": r_email_enviar,
             "atualizacao": r_atualizacao, "atualizar": r_atualizar, "config-atualizacao": r_config_atualizacao,
             "reexecutar": r_reexecutar, "reexecucoes": r_reexecucoes, "reexec-parar": r_reexec_parar, "reexec-limpar": r_reexec_limpar}

    def handler(app):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj):
                b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def _tratar(self):
                u = urllib.parse.urlsplit(self.path)
                q = dict(urllib.parse.parse_qsl(u.query))
                if u.path == "/":
                    if q.get("t") != app.token:
                        return self._json(403, {"erro": "acesso negado"})
                    b = UI_HTML.replace("{{TOKEN}}", app.token).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    return self.wfile.write(b)
                if not u.path.startswith("/api/") or self.headers.get("X-Token") != app.token or self.headers.get("Host") != app.host:
                    return self._json(403, {"erro": "acesso negado"})
                rota = App.ROTAS.get(u.path[5:])
                if not rota:
                    return self._json(404, {"erro": "não encontrado"})
                with app.lock:
                    app.ping = time.time()
                corpo = None
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    if n > 64 * 1024 * 1024:
                        return self._json(400, {"erro": "arquivo grande demais"})
                    try:
                        corpo = json.loads(self.rfile.read(n).decode("utf-8") or "null")
                    except ValueError:
                        corpo = None
                try:
                    self._json(200, rota(app, corpo, q))
                except Erro as e:
                    self._json(400, {"erro": str(e)})
                except Exception as e:
                    registrar_erro((app.cfg or {}).get("pasta", pasta_config()), traceback.format_exc())
                    self._json(400, {"erro": "erro inesperado: %r" % e})

            do_GET = do_POST = _tratar
        return H

    def rodar(self):
        global _say_hook
        srv = ThreadingHTTPServer(("127.0.0.1", 0), self.handler())
        srv.daemon_threads = True
        self.host = "127.0.0.1:%d" % srv.server_address[1]
        _say_hook = self.say
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        abrir_janela("http://%s/?t=%s" % (self.host, self.token))
        while True:
            time.sleep(2)
            with self.lock:
                sair = self.sair
                rodando = self.prog["rodando"] or any(i["estado"] == "rodando" for i in self.reexec.values())
                sem_ping = time.time() - self.ping
            if sair:
                time.sleep(1.5)  # deixa a resposta chegar na janela antes de fechar
                break
            with self.lock:
                fechou = self.fechar and time.time() - self.fechar > 6 and self.fechar > self.ping
            if rodando:
                continue
            if fechou or sem_ping > 240:
                break
        srv.shutdown()


# ======================================================================
# Início
# ======================================================================

def rodar_auto(cfg):
    pasta = cfg["pasta"] if cfg else r"C:\QlikMonitor"
    os.makedirs(pasta, exist_ok=True)

    if cfg and cfg["atualizacao"].get("automatica"):
        info = checar_atualizacao()
        if info.get("disponivel"):
            try:
                aplicar_atualizacao(info, ["--auto"])
                return  # a versão nova assume a verificação de hoje
            except Erro as x:
                registrar_erro(pasta, "atualização automática falhou: %s" % x)

    def falha(msg):
        registrar_erro(pasta, msg)
        try:
            enviar_falha(cfg, msg)
        except Erro as x:
            registrar_erro(pasta, "e-mail de falha não enviado: %s" % x)
        try:
            with open(os.path.join(pasta, "relatorio-%s.html" % hoje()), "w", encoding="utf-8") as fh:
                fh.write(relatorio_erro(msg, cfg))
        except OSError:
            pass
        App(cfg, erro_auto=msg).rodar()

    if not cfg:
        return falha("O programa ainda não foi configurado. Preencha a aba Configuração.")
    cred = carregar_cred()
    if not cred:
        return falha("Usuário e senha do Qlik não encontrados. Preencha em Configuração.")
    try:
        dia = verificar(cfg, cred)
    except Exception as e:
        return falha(str(e) if isinstance(e, Erro) else "erro inesperado: %r" % e)
    try:
        motivo = enviar_relatorio(cfg, dia)
        if motivo and cfg["email"].get("ativo"):
            registrar_erro(pasta, "e-mail não enviado: %s" % motivo)
    except Erro as x:
        registrar_erro(pasta, "e-mail não enviado: %s" % x)
    if problemas(dia):
        App(cfg).rodar()


def main():
    args = sys.argv[1:]
    if "--versao" in args:  # usado pela compilação automática para conferir o .exe
        i = args.index("--versao")
        destino = args[i + 1] if i + 1 < len(args) else None
        if destino:
            with open(destino, "w", encoding="utf-8") as fh:
                fh.write(VERSAO)
        else:
            mensagem("Monitor de cargas Qlik", "Versão " + VERSAO)
        return
    limpar_atualizacao_antiga()
    auto = "--auto" in args
    arquivo = next((a for a in args if not a.startswith("--")), None)
    cfg = carregar_config()
    if auto:
        rodar_auto(cfg)
    else:
        App(cfg, arquivo).rodar()


if __name__ == "__main__":
    # no .exe sem console não existe saída padrão; sem isso, avisos internos derrubariam threads
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")
    if sys.version_info < (3, 8):
        mensagem("Monitor de cargas Qlik", "Este programa precisa do Python 3.8 ou mais novo.")
        sys.exit(1)
    try:
        main()
    except Exception:
        detalhe = traceback.format_exc()
        try:
            with open(os.path.join(pasta_config(), "erro-programa.log"), "a", encoding="utf-8") as fh:
                fh.write("%s\n%s\n" % (datetime.now(), detalhe))
        except OSError:
            pass
        mensagem("Monitor de cargas Qlik", "O programa encontrou um erro e precisou fechar.\n\n" + detalhe[-800:] +
                 "\n\nDetalhes em %APPDATA%\\QlikMonitor\\erro-programa.log")
        sys.exit(1)
