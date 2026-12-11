"""Gera python/qlik_monitor.pyw (arquivo único) a partir do código e da interface.

Uso:  python tools/build.py
- python/qlik_monitor_src.py  -> código Python (com o marcador __UI_HTML__)
- ui/ui.html                   -> interface (a mesma janela para todas as versões)
Também copia a interface para legado/go-exe/ui.html (o Go embute o arquivo).
"""
import os
import shutil

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(RAIZ, "python", "qlik_monitor_src.py"), encoding="utf-8").read()
ui = open(os.path.join(RAIZ, "ui", "ui.html"), encoding="utf-8").read()
if "'''" in ui or ui.endswith("\\"):
    raise SystemExit("ui.html não pode conter ''' nem terminar com barra invertida")
destino = os.path.join(RAIZ, "python", "qlik_monitor.pyw")
with open(destino, "w", encoding="utf-8", newline="\r\n") as fh:
    fh.write(src.replace("UI_HTML = __UI_HTML__", "UI_HTML = r'''" + ui + "'''"))
shutil.copyfile(os.path.join(RAIZ, "ui", "ui.html"), os.path.join(RAIZ, "legado", "go-exe", "ui.html"))
print("gerado:", destino)
