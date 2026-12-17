"""Imprime a seção de uma versão do CHANGELOG.md, mais as instruções de download (notas da release)."""
import os
import re
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
versao = sys.argv[1]
txt = open(os.path.join(RAIZ, "CHANGELOG.md"), encoding="utf-8").read()
m = re.search(r"^## %s\b[^\n]*\n(.*?)(?=^## |\Z)" % re.escape(versao), txt, re.M | re.S)
print(m.group(1).strip() if m else "Versão %s." % versao)
print("""
---

**Qual arquivo baixar**

| Arquivo | Para quem |
| --- | --- |
| `QlikMonitor.exe` | Quem não tem Python. É só abrir. Alguns antivírus desconfiam de executáveis sem assinatura digital; se o seu bloquear, use o `.pyw`. |
| `qlik_monitor.pyw` | Quem tem Python 3.8 ou mais novo. Dê dois cliques, ou use o `.bat` do pacote `QlikMonitor-python`. |
| `MonitorCargasQlik-app-qlik` | O app de monitoramento que roda dentro do Qlik Sense (script e guias). |

Quem já usa o monitor recebe esta versão sozinho: ao abrir, ele avisa e atualiza com um clique.""")
