@echo off
rem Antares Archeo - Gerenciador de arquivos (versao do navegador).
rem Precisa so do Python (nao precisa instalar mais nada).
rem Esta janela preta fica aberta enquanto o programa roda. Para sair, use o botao "Encerrar" na pagina
rem ou feche esta janela.
cd /d "%~dp0"
python "antares_archeo.py"
if errorlevel 1 (
    echo.
    echo Nao foi possivel iniciar. Confira se o Python 3.9 ou mais novo esta instalado.
    pause
)
