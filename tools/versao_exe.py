"""Gera o arquivo de informações de versão do QlikMonitor.exe (usado pelo PyInstaller).

O Windows mostra esses dados em Propriedades > Detalhes do .exe.
"""
import os
import re

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(RAIZ, "python", "qlik_monitor_src.py"), encoding="utf-8").read()
v = re.search(r'^VERSAO = "([^"]+)"', src, re.M).group(1)
n = [int(x) for x in re.findall(r"\d+", v)[:4]]
n += [0] * (4 - len(n))
t = tuple(n)
print(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={t}, prodvers={t}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('041604B0', [
      StringStruct('CompanyName', 'Monitor de cargas Qlik'),
      StringStruct('FileDescription', 'Monitor de cargas Qlik'),
      StringStruct('FileVersion', '{v}'),
      StringStruct('InternalName', 'QlikMonitor'),
      StringStruct('OriginalFilename', 'QlikMonitor.exe'),
      StringStruct('ProductName', 'Monitor de cargas Qlik'),
      StringStruct('ProductVersion', '{v}'),
      StringStruct('Comments', 'https://github.com/gupcampos/Qlik-monitor')])]),
    VarFileInfo([VarStruct('Translation', [1046, 1200])])
  ]
)""")
