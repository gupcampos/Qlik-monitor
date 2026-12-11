@echo off
cd /d "%~dp0"
where pyw >nul 2>nul && (start "" pyw -3 "%~dp0qlik_monitor.pyw" & exit /b)
where pythonw >nul 2>nul && (start "" pythonw "%~dp0qlik_monitor.pyw" & exit /b)
echo Python nao encontrado neste computador.
echo Instale o Python 3 (python.org ou Microsoft Store) e tente de novo.
pause
