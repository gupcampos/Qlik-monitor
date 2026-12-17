"""Imprime a versão do app (VERSAO em python/qlik_monitor_src.py)."""
import os
import re

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(RAIZ, "python", "qlik_monitor_src.py"), encoding="utf-8").read()
print(re.search(r'^VERSAO = "([^"]+)"', src, re.M).group(1))
