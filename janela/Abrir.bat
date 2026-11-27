@echo off
rem Antares Archeo - Gerenciador de arquivos (versao de janela).
rem Com o AntaresArcheo.exe: nao precisa de nada instalado.
rem Sem o .exe: precisa de Python + "pip install nicegui pywebview".
cd /d "%~dp0"
if exist "AntaresArcheo.exe" (
    start "" "AntaresArcheo.exe"
) else (
    start "" pythonw "antares_archeo_gui.py"
)
