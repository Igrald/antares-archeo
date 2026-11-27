# Antares Archeo

*por Igor Martins*

Gerenciador de arquivos gratuito e somente leitura: mostra o que está ocupando espaço no seu computador, com gráficos clicáveis, para você decidir com calma o que manter.

![Tela principal do Antares Archeo](imagens/tela-principal.png)

## Download

Há duas versões do mesmo programa, com os mesmos recursos. Escolha uma:

| | **Janela (.exe)** | **Navegador (Python)** |
|---|---|---|
| Para quem é | Quer só clicar e usar | Já tem Python, ou usa outro sistema |
| O que baixar | Pasta `AntaresArcheo_Janela.zip` (com o `AntaresArcheo.exe` dentro) | Pasta `AntaresArcheo_Navegador.zip` (com o `antares_archeo.py` e o `Abrir.bat` dentro) |
| Precisa de | Windows 10 (testado) ou 11 (64 bits) | Python 3.13 (versão testada); deve funcionar a partir do 3.9, mas essas versões não foram testadas. Sem bibliotecas extras |
| Como abre | Executar o `AntaresArcheo.exe`; abre em janela própria | Dar dois cliques no `Abrir.bat`; abre no navegador padrão |

### Versão Janela (recomendada para a maioria)

O `AntaresArcheo.exe` tem cerca de 45 a 65 MB.

1. Abra a página de **[Releases](https://github.com/USUARIO/REPOSITORIO/releases/latest)**.
2. Na seção **Assets**, clique em `AntaresArcheo_Janela.zip`.
3. Clique com o botão direito no arquivo baixado e escolha **Extrair tudo**.
4. Dentro da pasta extraída, dê dois cliques em `AntaresArcheo.exe` para executar o programa.

A primeira abertura demora cerca de **40 a 60 segundos**. Aguarde; não clique de novo.

**Aviso do Windows (SmartScreen).** Como o programa não tem assinatura digital paga, o Windows pode mostrar a mensagem "O Windows protegeu seu computador". Para continuar:

1. Clique em **Mais informações**.
2. Clique em **Executar assim mesmo**.

O código-fonte é aberto e pode ser lido antes de usar: o arquivo `janela/antares_archeo_gui.py` está neste repositório. Quem preferir não usar o `.exe` pode usar a versão do navegador. Para conferir que o arquivo baixado é o original, compare o SHA-256 informado na página da Release com o resultado de `Get-FileHash AntaresArcheo.exe -Algorithm SHA256` no PowerShell. O hash da Release é o do `AntaresArcheo.exe`, e não o do arquivo `.zip`.

### Versão Navegador (Python)

1. Instale o Python 3.13 (versão testada). Deve funcionar a partir do 3.9, mas não foi testado nessas versões. Durante a instalação, marque a opção **Add Python to PATH**. Sem ela, o `Abrir.bat` pode mostrar uma mensagem de erro.
2. Na seção **Assets** da mesma página de Releases, clique em `AntaresArcheo_Navegador.zip`.
3. Clique com o botão direito no arquivo baixado e escolha **Extrair tudo**.
4. Dentro da pasta extraída, dê dois cliques em `Abrir.bat`. O programa abre no navegador padrão. Também é possível rodar `python antares_archeo.py` no terminal.

O navegador é só a tela: tudo roda no seu computador.

## O que o programa faz

- Analisa qualquer pasta, um disco inteiro (C:) ou uma unidade de rede.
- Mostra o resultado em gráficos: rosca, barras horizontais, barras verticais e treemap. Clique em um item para entrar na pasta ou ver o arquivo.
- Lista os maiores arquivos, com filtros por tamanho, nome, extensão, idade e categoria.
- Agrupa os arquivos por tipo: vídeos, imagens, documentos, compactados, programas, código e outros.
- Encontra arquivos duplicados (compara tamanho, início e conteúdo completo) e nomes parecidos.
- Permite marcar itens e, depois, mostrar os selecionados no Explorer ou copiar os caminhos. Quem apaga é você, no Explorer.
- Avisa quando um item faz parte do Windows ou de programas instalados, para você ter cuidado.
- Tem filtros de proteção: esconder, avisar ou mostrar só certos tipos de arquivo (por exemplo, arquivos de projeto ou senhas).
- Mostra a temperatura do disco e faz uma verificação de saúde, com relatório que pode ser salvo em PNG.

![Escolher a pasta para analisar](imagens/escolher-pasta.png)

## Segurança e privacidade

- **Somente leitura:** o programa não apaga, move, renomeia nem altera os seus arquivos. Quem decide apagar é você, no Explorer. Antes de excluir qualquer coisa, confira mais de uma vez e, se for algo importante, faça backup. O programa é fornecido sem garantia (veja o arquivo [LICENSE](LICENSE)).
- **Sem internet:** nada sai do computador. Não há conta, telemetria nem anúncio.
- **O que ele grava:** preferências (cores, modo leve, filtros), arquivos temporários das verificações em `%LOCALAPPDATA%\AntaresArcheo` e o PNG do relatório, somente se você clicar em baixar.
- **Acesso local:** o servidor do programa aceita conexões só deste computador (`127.0.0.1`).
- **Administrador:** a temperatura e as verificações do disco pedem a permissão do Windows (UAC). Sem ela, o programa mostra só o que consegue.

### Sobre a saúde do disco

- **Temperatura:** é só uma leitura do contador que o próprio disco já mantém. Não escreve no disco.
- **Verificação leve:** só lê os mesmos contadores e o estado dos volumes.
- **Verificação pesada:** usa `chkdsk /scan`, que apenas examina e não corrige nada. Ela pode usar bastante o disco por alguns minutos. Em um disco que já apresenta defeitos, faça backup antes e evite repetir a verificação.
- Alguns discos não informam temperatura ou vida útil. Nesses casos, o programa mostra "não informada", e não inventa um número.

## Requisitos

- **Windows 10 (testado) ou Windows 11, 64 bits.** O Windows 11 ainda não foi testado, mas deve funcionar. A versão Janela também precisa do WebView2 do Microsoft Edge, que já vem no Windows atualizado.
- **macOS e Linux:** a versão Navegador deve funcionar para a análise e os gráficos, mas ainda não foi testada. Verificação de disco e temperatura existem só no Windows.

## Limites conhecidos

- O programa foi testado no **Windows 10**. O **Windows 11 ainda não foi testado**, mas deve funcionar.
- Não foi testado em HDD (disco mecânico), mas provavelmente funciona.
- Não foi testado em macOS, Linux nem em outros computadores além do de desenvolvimento.
- A temperatura de CPU não é mostrada: o programa mede só o disco.
- Se o chkdsk não conseguir examinar o disco (em alguns casos ele o enxerga como "RAW", o que já aconteceu em um dos computadores de teste), o programa faz um teste de leitura dos arquivos no lugar.
- Nomes parecidos podem ser arquivos diferentes. Confira antes de apagar qualquer coisa.

## Para desenvolvedores

O código está em `janela/antares_archeo_gui.py` (versão janela) e `navegador/antares_archeo.py` (versão navegador).

Para gerar o `.exe` a partir do código, instale as versões testadas das dependências:

```powershell
pip install nicegui==3.15.0 pywebview==6.2.1 pyinstaller==6.22.1
```

Depois rode a partir da pasta `janela/`, trocando `PASTA_DO_NICEGUI` pelo caminho mostrado por `python -c "import nicegui, os; print(os.path.dirname(nicegui.__file__))"`:

```powershell
python -m PyInstaller --name AntaresArcheo --noconfirm --windowed --onefile --icon antares_archeo.ico --add-data "antares_archeo.ico;." --add-data "PASTA_DO_NICEGUI;nicegui" antares_archeo_gui.py
```

O `.exe` aparece na pasta `dist/`.

Se for distribuir o `.exe`, copie os dados do NiceGUI sem as pastas `__pycache__`. Ao compilar, os caminhos da máquina de quem compila podem ficar gravados dentro do pacote.

Stack: Python 3.13, biblioteca padrão, NiceGUI 3.15.0, pywebview 6.2.1, ECharts e PyInstaller 6.22.1.

## Autor

O Antares Archeo foi criado por **Igor Martins**, formado em Tecnologia em Banco de Dados.

O projeto nasceu de uma necessidade real: ao limpar o disco, acabava entrando em várias pastas parecidas sem saber quais eram as maiores nem o que podia apagar. Faltava uma ferramenta simples e segura, que mostrasse o que ocupa espaço sem mexer em nada.

O projeto é aberto para uso, estudo e melhorias. Sugestões são bem-vindas: abra uma *issue* neste repositório. Veja também os outros projetos do autor em [github.com/USUARIO](https://github.com/USUARIO).

## Licença

Este projeto usa a licença MIT. Veja o arquivo [LICENSE](LICENSE). Há também uma tradução informal em português: [LICENSE-pt-BR.md](LICENSE-pt-BR.md). Em caso de dúvida, vale o texto em inglês.
