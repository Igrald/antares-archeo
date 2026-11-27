#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Antares Archeo  -  Gerenciador de arquivos  (versao de JANELA, programa de desktop, feita com NiceGUI).

Esta e a versao usada para gerar o AntaresArcheo.exe (quem nao tem Python).
Quem tem Python e prefere o NAVEGADOR deve usar o outro arquivo, antares_archeo.py,
que nao precisa de NiceGUI e abre bem mais rapido.

SOMENTE LEITURA: nao apaga, nao move, nao renomeia e nao cria arquivos seus. So le o disco e
abre o Explorer nos itens que voce escolher. Roda no seu computador; nada sai para a internet.
(Unico arquivo que grava: suas preferencias de cor, na pasta AntaresArcheo dentro de APPDATA.)

    pip install nicegui pywebview
    python antares_archeo_gui.py
"""
import os, sys, re, json, time, heapq, hashlib, shutil, socket, threading, subprocess, webbrowser, stat
import html as _html
import asyncio
import textwrap
import multiprocessing
from collections import defaultdict

# executavel sem console (PyInstaller --windowed): stdout/stderr podem ser None
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")

APPDIR = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "AntaresArcheo")
os.environ.setdefault("NICEGUI_STORAGE_PATH", APPDIR)  # evita criar a pasta .nicegui onde voce executou

from nicegui import ui, app, run  # noqa: E402

sys.setrecursionlimit(6000)
IS_WIN = os.name == "nt"
TOKEN = ""
PORT = 0


# ----------------------------------------------------------------- arvore
class Node:
    __slots__ = ("name", "isdir", "size", "mtime", "children", "parent", "nfiles")

    def __init__(self, name, isdir, size=0, mtime=0.0, parent=None):
        self.name = name
        self.isdir = isdir
        self.size = size
        self.mtime = mtime
        self.children = [] if isdir else None
        self.parent = parent
        self.nfiles = 0 if isdir else 1


class ApiError(Exception):
    pass


class State:
    root = None
    root_path = None
    scan_id = 0
    scanning = False
    cancel = False
    files = 0
    dirs = 0
    bytes_ = 0
    errors = 0
    current = ""
    started = 0.0
    elapsed = 0.0
    disk = None
    threads = 1
    kind = ""
    light = False


ST = State()
DUP = {"running": False, "phase": "", "done": 0, "total": 0, "result": None, "error": None}


def within(p, root):
    np_ = os.path.normcase(os.path.abspath(p))
    nr = os.path.normcase(os.path.abspath(root))
    return np_ == nr or np_.startswith(nr.rstrip("\\/") + os.sep)


def node_path(n):
    parts = []
    while n.parent is not None:
        parts.append(n.name)
        n = n.parent
    parts.append(n.name)  # raiz guarda o caminho completo
    return os.path.join(*reversed(parts))


def find_node(path):
    if ST.root is None:
        raise ApiError("Nenhuma pasta analisada ainda.")
    if not within(path, ST.root_path):
        raise ApiError("Caminho fora da pasta analisada.")
    rel = os.path.relpath(os.path.abspath(path), os.path.abspath(ST.root_path))
    n = ST.root
    if rel == ".":
        return n
    for part in rel.split(os.sep):
        low = os.path.normcase(part)
        for c in n.children or ():
            if os.path.normcase(c.name) == low:
                n = c
                break
        else:
            raise ApiError("Item nao encontrado na analise (pode ter sido movido).")
    return n


def iter_files(node):
    act = flt_active()
    stack = [node]
    while stack:
        n = stack.pop()
        if n.isdir:
            if act and n is not node and flt_dir_hidden(n):
                continue
            stack.extend(n.children)
        elif not act or not flt_file_hidden(n):
            yield n


def adjust(n, dsize, dfiles):
    while n is not None:
        n.size += dsize
        n.nfiles += dfiles
        n = n.parent


# ----------------------------------------------------------------- scanner (varias leituras em paralelo)
import queue

_LOCK = threading.Lock()


def drive_kind(path):
    """'hdd' | 'ssd' | 'rede' | '?'  (Windows). Nao precisa de administrador: so consulta o tipo do disco."""
    if not IS_WIN:
        return "?"
    try:
        import ctypes
        from ctypes import wintypes
        ap = os.path.abspath(path)
        if ap.startswith("\\\\"):
            return "rede"
        drive = os.path.splitdrive(ap)[0]
        if not drive:
            return "?"
        k32 = ctypes.windll.kernel32
        if k32.GetDriveTypeW(drive + "\\") == 4:
            return "rede"
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
        k32.DeviceIoControl.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        h = k32.CreateFileW("\\\\.\\" + drive, 0, 3, None, 3, 0, None)  # acesso 0: apenas consultar
        if not h or h == ctypes.c_void_p(-1).value:
            return "?"

        class Query(ctypes.Structure):
            _fields_ = [("PropertyId", ctypes.c_int), ("QueryType", ctypes.c_int), ("Extra", ctypes.c_ubyte * 1)]

        q = Query(7, 0, (ctypes.c_ubyte * 1)(0))  # StorageDeviceSeekPenaltyProperty
        out = (ctypes.c_ubyte * 16)()
        ret = wintypes.DWORD(0)
        ok = k32.DeviceIoControl(h, 0x002D1400, ctypes.byref(q), ctypes.sizeof(q), out, 16, ctypes.byref(ret), None)
        k32.CloseHandle(h)
        if ok and ret.value >= 9:
            return "hdd" if out[8] else "ssd"
    except Exception:  # noqa
        pass
    return "?"


def pick_threads(kind, light):
    """Modo leve = 1 leitura por vez. HDD = 2. Demais casos (SSD, rede, desconhecido) = 4."""
    if light:
        return 1
    return 2 if kind == "hdd" else 4


def _lower_priority():
    if not IS_WIN:
        return
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.GetCurrentThread.restype = ctypes.c_void_p
        k32.SetThreadPriority.argtypes = [ctypes.c_void_p, ctypes.c_int]
        k32.SetThreadPriority(k32.GetCurrentThread(), -1)  # THREAD_PRIORITY_BELOW_NORMAL
    except Exception:  # noqa
        pass


def _scan_one(node, path, loc):
    """Le UMA pasta: cria os filhos e devolve as subpastas a visitar."""
    subs = []
    try:
        with os.scandir(path) as it:
            for e in it:
                if ST.cancel:
                    break
                try:
                    if e.is_symlink():
                        continue
                    st = e.stat(follow_symlinks=False)
                    if stat.S_ISDIR(st.st_mode):
                        if getattr(st, "st_file_attributes", 0) & 0x400:  # junction/reparse: evita ciclos
                            continue
                        child = Node(e.name, True, 0, st.st_mtime, node)
                        node.children.append(child)
                        subs.append((child, e.path))
                    else:
                        node.children.append(Node(e.name, False, st.st_size, st.st_mtime, node))
                        loc[0] += 1
                        loc[1] += st.st_size
                except OSError:
                    loc[2] += 1
    except OSError:
        loc[2] += 1
    loc[3] += 1
    return subs


def _worker(q):
    if ST.light:
        _lower_priority()
    while True:
        item = q.get()
        try:
            if item is None:
                return
            if ST.cancel:
                continue
            node, path = item
            loc = [0, 0, 0, 0]
            subs = _scan_one(node, path, loc)
            with _LOCK:
                ST.files += loc[0]
                ST.bytes_ += loc[1]
                ST.errors += loc[2]
                ST.dirs += loc[3]
                ST.current = path
            for s in subs:
                q.put(s)
        finally:
            q.task_done()


def _aggregate(root):
    """Soma tamanho e numero de arquivos de baixo para cima (depois que todas as threads terminaram)."""
    order = []
    stack = [root]
    while stack:
        n = stack.pop()
        order.append(n)
        for c in n.children:
            if c.isdir:
                stack.append(c)
    for n in reversed(order):
        s = k = 0
        for c in n.children:
            s += c.size
            k += c.nfiles
        n.size = s
        n.nfiles = k


def run_scan(path, nthreads):
    try:
        root = Node(path, True, 0, 0.0, None)
        q = queue.Queue()
        q.put((root, path))
        workers = [threading.Thread(target=_worker, args=(q,), daemon=True) for _ in range(nthreads)]
        for w in workers:
            w.start()
        q.join()
        for _ in workers:
            q.put(None)
        for w in workers:
            w.join()
        if not ST.cancel:
            _aggregate(root)
            ST.root = root
            ST.root_path = path
            ST.scan_id += 1
            if flt_active():
                flt_prepare()
            try:
                du = shutil.disk_usage(path)
                ST.disk = {"total": du.total, "used": du.used, "free": du.free}
            except OSError:
                ST.disk = None
    finally:
        ST.elapsed = time.time() - ST.started
        ST.scanning = False
        ST.current = ""


def start_scan(path, light=False):
    if ST.scanning:
        raise ApiError("Ja existe uma analise em andamento.")
    path = (path or "").strip().strip('"')
    if re.fullmatch(r"[A-Za-z]:", path):
        path += "\\"
    path = os.path.normpath(path)
    if not os.path.isdir(path):
        raise ApiError("Pasta nao encontrada: " + path)
    ST.kind = drive_kind(path)
    ST.light = bool(light)
    ST.threads = pick_threads(ST.kind, ST.light)
    ST.scanning, ST.cancel = True, False
    ST.files = ST.dirs = ST.bytes_ = ST.errors = 0
    ST.started = time.time()
    threading.Thread(target=run_scan, args=(path, ST.threads), daemon=True).start()


# ----------------------------------------------------------------- categorias
CATS = {
    "Vídeos": "mp4 mkv avi mov wmv flv webm m4v mpg mpeg ts m2ts vob 3gp",
    "Imagens": "jpg jpeg png gif bmp tif tiff webp heic raw cr2 nef arw dng psd ai svg ico",
    "Áudio": "mp3 wav flac aac ogg m4a wma opus aiff mid",
    "Documentos": "pdf doc docx xls xlsx ppt pptx txt rtf odt ods csv md epub mobi",
    "Compactados": "zip rar 7z tar gz bz2 xz tgz cab",
    "Imagens de disco / Instaladores": "iso img vhd vhdx vmdk msi pkg dmg apk",
    "Programas e bibliotecas": "exe dll sys lib so dylib bin com",
    "Código e dados de dev": "py js ts jsx tsx java c cpp h cs go rs php rb html css json xml yml yaml sql ipynb pyc class o map log",
    "Bancos de dados e backups": "db sqlite sqlite3 mdb accdb bak sql dump mdf ldf pst ost",
}
EXT2CAT = {}
for _c, _e in CATS.items():
    for _x in _e.split():
        EXT2CAT["." + _x] = _c


def category(name):
    return EXT2CAT.get(os.path.splitext(name)[1].lower(), "Outros")


# ----------------------------------------------------------------- o que e do Windows (descoberto na hora, em cada PC)
# Nada aqui e fixo no computador de quem fez o programa: os locais saem das variaveis de ambiente e do proprio Windows
# do computador onde o programa esta rodando, e tambem do atributo "arquivo de sistema" que o Windows marca nos itens.
WIN_LBL = {"windows": "WINDOWS", "programa": "PROGRAMAS", "dados": "DADOS DE APPS"}
_WC = {"r": None, "drives": {}}


def _norm(p):
    return os.path.normcase(os.path.normpath(p)) if p else None


def _win_setup():
    if _WC["r"] is None:
        r = {"sysroot": _norm(os.environ.get("SystemRoot") or os.environ.get("windir")), "pf": [], "pd": _norm(os.environ.get("ProgramData"))}
        for n in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
            v = _norm(os.environ.get(n))
            if v and v not in r["pf"]:
                r["pf"].append(v)
        r["sysdrive"] = os.path.splitdrive(r["sysroot"] or "")[0] or _norm(os.environ.get("SystemDrive") or "c:")
        _WC["r"] = r
    return _WC["r"]


def _drive_has_windows(drive):
    """Outra instalacao do Windows no mesmo PC (outra unidade)? Confere pelo arquivo central do sistema."""
    if drive not in _WC["drives"]:
        try:
            _WC["drives"][drive] = os.path.isfile(drive + "\\Windows\\System32\\ntoskrnl.exe")
        except OSError:
            _WC["drives"][drive] = False
    return _WC["drives"][drive]


_ROOT_WIN = {
    "$recycle.bin": ("Lixeira do Windows", "Para liberar espaço, esvazie pela própria Lixeira. Mexer aqui à mão pode dar problema."),
    "system volume information": ("Pontos de restauração do Windows", "O Windows usa isto para restaurar o sistema. Cuidado ao manusear."),
    "recovery": ("Recuperação do Windows", "Usada para recuperar o PC se ele não ligar. Cuidado ao manusear."),
    "boot": ("Inicialização do Windows", "Sem isto o PC pode não ligar. Cuidado ao manusear."),
    "$winreagent": ("Recuperação do Windows", "Arquivos de atualização/recuperação. Cuidado ao manusear."),
    "$sysreset": ("Restauração do Windows", "Arquivos de restauração do sistema. Cuidado ao manusear."),
    "$windows.~bt": ("Atualização do Windows", "Arquivos de uma atualização. Deixe o Windows limpar sozinho."),
    "$windows.~ws": ("Atualização do Windows", "Arquivos de uma atualização. Deixe o Windows limpar sozinho."),
    "$getcurrent": ("Atualização do Windows", "Arquivos de uma atualização. Deixe o Windows limpar sozinho."),
    "config.msi": ("Instalador do Windows", "Usado por instalações em andamento. Cuidado ao manusear."),
    "msocache": ("Cache de instalação do Office", "Faz parte do Office instalado. Cuidado ao manusear."),
    "perflogs": ("Registros de desempenho do Windows", "Pasta do sistema. Cuidado ao manusear."),
    "documents and settings": ("Atalho do Windows", "Atalho de compatibilidade do Windows. Não mexa."),
    "windows.old": ("Cópia do Windows anterior", "Para remover, use a Limpeza de Disco do Windows (arquivos de instalação anteriores). Cuidado ao manusear."),
    "pagefile.sys": ("Memória virtual do Windows", "O Windows usa como extensão da memória. Cuidado ao manusear."),
    "hiberfil.sys": ("Arquivo de hibernação do Windows", "Só dá para reduzir desativando a hibernação nas configurações de energia. Cuidado ao manusear."),
    "swapfile.sys": ("Memória virtual do Windows", "Usado pelo Windows e pelos aplicativos modernos. Cuidado ao manusear."),
    "bootmgr": ("Gerenciador de inicialização", "Sem este arquivo o PC não liga. Cuidado ao manusear."),
    "bootnxt": ("Inicialização do Windows", "Parte da inicialização do Windows. Cuidado ao manusear."),
    "bootsect.bak": ("Inicialização do Windows", "Cópia de segurança da inicialização. Cuidado ao manusear."),
    "dumpstack.log": ("Registro de falhas do Windows", "Arquivo do sistema. Cuidado ao manusear."),
    "dumpstack.log.tmp": ("Registro de falhas do Windows", "Arquivo do sistema. Cuidado ao manusear."),
}
_WIN_SUB = {
    "system32": ("Núcleo do Windows", "É a parte mais importante do sistema. Mexer em qualquer coisa aqui pode impedir o PC de ligar. Cuidado ao manusear."),
    "syswow64": ("Núcleo do Windows (32 bits)", "Parte essencial do sistema. Cuidado ao manusear."),
    "winsxs": ("Repositório de componentes do Windows", "Parece enorme e cheio de cópias, mas não é seguro mexer aqui. Para liberar espaço use a Limpeza de Disco do Windows."),
    "installer": ("Instaladores do Windows", "Necessário para atualizar ou desinstalar programas. Cuidado ao manusear."),
    "softwaredistribution": ("Atualizações do Windows", "Cache do Windows Update. Deixe o Windows gerenciar."),
    "fonts": ("Fontes do Windows", "Fontes instaladas no sistema. Cuidado ao manusear."),
    "servicing": ("Manutenção do Windows", "Usada nas atualizações. Cuidado ao manusear."),
    "assembly": ("Componentes do Windows (.NET)", "Parte do sistema. Cuidado ao manusear."),
    "microsoft.net": ("Componentes do Windows (.NET)", "Parte do sistema. Cuidado ao manusear."),
    "boot": ("Inicialização do Windows", "Sem isto o PC pode não ligar. Cuidado ao manusear."),
}


def win_info(path, deep=False):
    """None se o item nao e do Windows; senao {'n': nivel, 't': titulo, 'd': explicacao}.
    deep=True tambem confere o atributo 'arquivo de sistema' marcado pelo proprio Windows."""
    if not IS_WIN or not path:
        return None
    try:
        ap = _norm(path)
        drive, rest = os.path.splitdrive(ap)
        if not drive:
            return None
        parts = [x for x in rest.split(os.sep) if x]
        if not parts:
            return None
        R = _win_setup()
        top = parts[0]
        # 1) pasta do Windows (a deste PC, ou outra instalacao em outra unidade)
        in_win = bool(R["sysroot"]) and (ap == R["sysroot"] or ap.startswith(R["sysroot"] + os.sep))
        if not in_win and top == "windows" and _drive_has_windows(drive):
            in_win = True
        if in_win:
            idx = 1
            sub = parts[idx] if len(parts) > idx else ""
            if drive == R["sysdrive"] and R["sysroot"] and R["sysroot"].count(os.sep) > 1:  # sysroot fora da raiz (raro)
                sub = parts[R["sysroot"].count(os.sep)] if len(parts) > R["sysroot"].count(os.sep) else ""
            t, d = _WIN_SUB.get(sub, ("Pasta do Windows", "Isto faz parte do Windows. Cuidado ao manusear: mexer aqui pode afetar o funcionamento do PC."))
            return {"n": "windows", "t": t, "d": d}
        # 2) nomes especiais na raiz da unidade
        if top in _ROOT_WIN and len(parts) >= 1:
            t, d = _ROOT_WIN[top]
            return {"n": "windows", "t": t, "d": d}
        # 3) programas instalados
        if any(ap == pf or ap.startswith(pf + os.sep) for pf in R["pf"]) or (drive == R["sysdrive"] and top in ("program files", "program files (x86)")):
            return {"n": "programa", "t": "Programa instalado", "d": "Pasta de um programa instalado: cuidado ao manusear. Para remover o programa, desinstale pelo Windows (Configurações > Aplicativos)."}
        # 4) dados de programas
        if (R["pd"] and (ap == R["pd"] or ap.startswith(R["pd"] + os.sep))) or (drive == R["sysdrive"] and top == "programdata"):
            return {"n": "dados", "t": "Dados de programas", "d": "Configurações e dados dos programas instalados. Cuidado ao manusear: mexer aqui pode fazer programas pararem de funcionar."}
        if top == "users" and len(parts) >= 3:
            if parts[2] == "appdata":
                return {"n": "dados", "t": "Dados de aplicativos do usuário", "d": "Configurações e dados dos seus programas. Cuidado ao manusear: mexer aqui pode fazer programas pararem de funcionar ou perderem seus ajustes."}
            if parts[2].startswith("ntuser."):
                return {"n": "windows", "t": "Perfil do usuário no Windows", "d": "Guarda as configurações da sua conta do Windows. Cuidado ao manusear."}
        if top == "users" and len(parts) == 2 and parts[1] in ("default", "default user", "all users"):
            return {"n": "windows", "t": "Modelo de perfil do Windows", "d": "O Windows usa como base para novas contas de usuário. Cuidado ao manusear."}
        # 5) o proprio Windows marcou como "arquivo de sistema"
        if deep:
            at = getattr(os.lstat(path), "st_file_attributes", 0)
            if at & 0x4 and not (at & 0x400):
                return {"n": "windows", "t": "Arquivo de sistema", "d": "O próprio Windows marcou este item como arquivo de sistema. Cuidado ao manusear."}
    except OSError:
        return None
    return None


def win_tag(path, deep=False):
    w = win_info(path, deep)
    return w if w else None


# ----------------------------------------------------------------- filtros de protecao (o que a pessoa NAO quer ver nem apagar sem querer)
FLT = {"hide_files": [], "hide_dirs": [], "warn": [], "only": []}


def _norm_ext(e):
    e = str(e or "").strip().lower().replace("*", "")
    if not e or e == ".":
        return ""
    return e if e.startswith(".") else "." + e


def flt_set(body):
    for k in FLT:
        out = []
        for x in (body.get(k) or [])[:300]:
            x = _norm_ext(x)
            if x and x not in out:
                out.append(x)
        FLT[k] = out
    return dict(FLT)


def flt_active():
    return any(FLT.values())


def flt_warnset():
    return set(FLT["hide_files"]) | set(FLT["hide_dirs"]) | set(FLT["warn"])


_FLOCK = threading.Lock()
_EC = {"sid": None, "d": {}}  # por tipo: {id(pasta): quantos arquivos desse tipo ha dentro dela (em qualquer nivel)}


def flt_prepare():
    """Calcula (so o que faltar) quais pastas contem cada tipo vigiado. Trocar/remover filtros ja calculados nao refaz a conta."""
    exts = flt_warnset() | set(FLT["only"])
    if ST.root is None or not exts:
        return
    with _FLOCK:
        if _EC["sid"] != ST.scan_id:
            _EC["sid"] = ST.scan_id
            _EC["d"] = {}
        miss = {e for e in exts if e not in _EC["d"]}
        if not miss:
            return
        maps = {e: {} for e in miss}
        local = {}
        order = []
        stack = [ST.root]
        while stack:
            n = stack.pop()
            order.append(n)
            stack.extend(c for c in n.children if c.isdir)
        for n in reversed(order):
            d = None
            for c in n.children:
                if c.isdir:
                    cd = local.pop(id(c), None)
                    if cd:
                        if d is None:
                            d = {}
                        for k, v in cd.items():
                            d[k] = d.get(k, 0) + v
                else:
                    e = os.path.splitext(c.name)[1].lower()
                    if e in miss:
                        if d is None:
                            d = {}
                        d[e] = d.get(e, 0) + 1
            if d:
                nid = id(n)
                for k, v in d.items():
                    maps[k][nid] = v
                local[nid] = d
        _EC["d"].update(maps)


def flt_cnt(n, e):
    m = _EC["d"].get(e) if _EC["sid"] == ST.scan_id else None
    if m is None:
        flt_prepare()
        m = _EC["d"].get(e) or {}
    return m.get(id(n), 0)


def flt_has(n):
    """Tipos marcados que existem dentro da pasta: [{'ext': '.clip', 'n': 3}]"""
    out = []
    for e in flt_warnset():
        c = flt_cnt(n, e)
        if c:
            out.append({"ext": e, "n": c})
    out.sort(key=lambda x: -x["n"])
    return out


def flt_dir_hidden(n):
    for e in FLT["hide_dirs"]:
        if flt_cnt(n, e):
            return True
    if FLT["only"]:
        return not any(flt_cnt(n, e) for e in FLT["only"])
    return False


def flt_file_hidden(f):
    e = os.path.splitext(f.name)[1].lower()
    if e in FLT["hide_files"]:
        return True
    return bool(FLT["only"]) and e not in FLT["only"]


def flt_mark(name):
    e = os.path.splitext(name)[1].lower()
    return e if e in flt_warnset() else ""


# ----------------------------------------------------------------- API de dados
def api_tree(path):
    n = find_node(path)
    if not n.isdir:
        raise ApiError("Nao e uma pasta.")
    base = node_path(n)
    kids = sorted(n.children, key=lambda c: -c.size)
    nall = len(kids)
    if flt_active():
        kids = [c for c in kids if not (flt_dir_hidden(c) if c.isdir else flt_file_hidden(c))]
    out = []
    deep = ST.kind != "rede"  # em rede, so os locais conhecidos (conferir atributo de cada item seria lento)
    for c in kids[:3000]:
        cp = os.path.join(base, c.name)
        out.append({"name": c.name, "path": cp, "isdir": c.isdir,
                    "size": c.size, "mtime": c.mtime, "nfiles": c.nfiles, "win": win_info(cp, deep),
                    "has": flt_has(c) if c.isdir else [], "mk": "" if c.isdir else flt_mark(c.name)})
    crumbs = []
    cur = n
    while cur is not None:
        crumbs.append({"name": cur.name if cur.parent is None else cur.name, "path": node_path(cur)})
        cur = cur.parent
    crumbs.reverse()
    return {"path": base, "name": n.name, "size": n.size, "nfiles": n.nfiles, "root_size": ST.root.size,
            "crumbs": crumbs, "children": out, "total_children": len(kids), "win": win_info(base, deep),
            "has": flt_has(n), "hidden_n": nall - len(kids)}


def api_files(q):
    n = find_node(q.get("path", [ST.root_path])[0])
    minb = float(q.get("min_mb", ["0"])[0] or 0) * 1048576
    text = q.get("q", [""])[0].lower().strip()
    exts = {"." + e.strip().lower().lstrip(".") for e in q.get("ext", [""])[0].split(",") if e.strip()}
    older = float(q.get("older", ["0"])[0] or 0)
    cutoff = time.time() - older * 86400 if older else None
    cat = q.get("cat", [""])[0]
    limit = min(int(q.get("limit", ["300"])[0] or 300), 2000)
    matches = []
    total = 0
    for f in iter_files(n):
        if f.size < minb:
            continue
        if text and text not in f.name.lower():
            continue
        if exts and os.path.splitext(f.name)[1].lower() not in exts:
            continue
        if cutoff and f.mtime > cutoff:
            continue
        if cat and category(f.name) != cat:
            continue
        matches.append(f)
        total += f.size
    top = heapq.nlargest(limit, matches, key=lambda f: f.size)
    rows = [{"name": f.name, "path": node_path(f), "folder": node_path(f.parent), "size": f.size, "mtime": f.mtime,
             "mk": flt_mark(f.name), "win": win_info(node_path(f), ST.kind != "rede")} for f in top]
    return {"rows": rows, "count": len(matches), "total_size": total}


def api_types(path):
    n = find_node(path)
    agg = defaultdict(lambda: [0, 0])
    exts = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    for f in iter_files(n):
        c = category(f.name)
        agg[c][0] += f.size
        agg[c][1] += 1
        e = os.path.splitext(f.name)[1].lower() or "(sem extensão)"
        exts[c][e][0] += f.size
        exts[c][e][1] += 1
    res = []
    for c, (s, k) in sorted(agg.items(), key=lambda kv: -kv[1][0]):
        top = sorted(exts[c].items(), key=lambda kv: -kv[1][0])[:6]
        res.append({"cat": c, "size": s, "count": k,
                    "top": [{"ext": e, "size": v[0], "count": v[1]} for e, v in top]})
    return {"cats": res, "total": n.size}


_clean1 = re.compile(r"\(\d+\)|\[\d+\]")
_clean2 = re.compile(r"\b(copy|copia|cópia|copy of|cópia de|final|novo|new|backup|bkp|old|antigo|v\d+|rev\d+)\b")


def sim_key(name):
    stem = os.path.splitext(name)[0].lower()
    stem = re.sub(r"[_\-.]+", " ", stem)
    stem = _clean1.sub("", stem)
    stem = _clean2.sub("", stem)
    stem = re.sub(r"\d+", "", stem)
    stem = re.sub(r"[^\w]|_", "", stem)
    return stem


def api_similar(q):
    n = find_node(q.get("path", [ST.root_path])[0])
    minb = float(q.get("min_mb", ["1"])[0] or 0) * 1048576
    groups = defaultdict(list)
    for f in iter_files(n):
        k = sim_key(f.name)
        if len(k) >= 3:
            groups[k].append(f)
    res = []
    for k, fl in groups.items():
        if len(fl) < 2:
            continue
        tot = sum(f.size for f in fl)
        if tot < minb:
            continue
        res.append((tot, k, fl))
    res.sort(key=lambda t: -t[0])
    out = []
    for tot, k, fl in res[:300]:
        fl.sort(key=lambda f: -f.size)
        out.append({"key": k, "total": tot, "count": len(fl),
                    "files": [{"path": node_path(f), "name": f.name, "size": f.size, "mtime": f.mtime,
                               "mk": flt_mark(f.name), "win": win_info(node_path(f), ST.kind != "rede")} for f in fl[:60]]})
    return {"groups": out, "total_groups": len(res)}


# ----------------------------------------------------------------- duplicados
def _hash(path, limit=None, count_bytes=False):
    h = hashlib.blake2b(digest_size=16)
    read = 0
    with open(path, "rb") as fh:
        while True:
            want = 1 << 20 if limit is None else min(1 << 20, limit - read)
            if want <= 0:
                break
            b = fh.read(want)
            if not b:
                break
            h.update(b)
            read += len(b)
            if count_bytes:
                DUP["done"] += len(b)
    return h.hexdigest()


def run_dups(scope, min_size):
    try:
        by_size = defaultdict(list)
        for f in iter_files(scope):
            if f.size >= min_size and f.size > 0:
                by_size[f.size].append(f)
        cands = [(s, g) for s, g in by_size.items() if len(g) > 1]
        DUP.update(phase="Comparando início dos arquivos", done=0, total=sum(len(g) for _, g in cands))
        partial = defaultdict(list)
        for s, g in cands:
            for f in g:
                p = node_path(f)
                try:
                    partial[(s, _hash(p, 65536))].append(p)
                except OSError:
                    pass
                DUP["done"] += 1
        cands2 = [(k, v) for k, v in partial.items() if len(v) > 1]
        DUP.update(phase="Conferindo conteúdo completo", done=0,
                   total=sum(k[0] * len(v) for k, v in cands2 if k[0] > 65536) or 1)
        full = defaultdict(list)
        for (s, ph), paths in cands2:
            for p in paths:
                try:
                    full[(s, _hash(p, None, True) if s > 65536 else ph)].append(p)
                except OSError:
                    pass
        groups = []
        for (s, _h), paths in full.items():
            if len(paths) > 1:
                files = []
                for p in paths:
                    try:
                        files.append({"path": p, "mtime": os.path.getmtime(p), "mk": flt_mark(os.path.basename(p)), "win": win_info(p, True)})
                    except OSError:
                        pass
                if len(files) > 1:
                    files.sort(key=lambda x: x["mtime"])
                    groups.append({"size": s, "count": len(files), "wasted": s * (len(files) - 1), "files": files})
        groups.sort(key=lambda g: -g["wasted"])
        DUP["result"] = {"groups": groups[:400], "total_groups": len(groups),
                         "wasted": sum(g["wasted"] for g in groups)}
    except Exception as e:  # noqa
        DUP["error"] = str(e)
    finally:
        DUP["running"] = False


def start_dups(path, min_mb):
    if DUP["running"]:
        raise ApiError("Busca de duplicados ja em andamento.")
    scope = find_node(path)
    DUP.update(running=True, phase="Agrupando por tamanho", done=0, total=1, result=None, error=None, scope=path)
    threading.Thread(target=run_dups, args=(scope, int(float(min_mb) * 1048576)), daemon=True).start()


# ----------------------------------------------------------------- navegador de pastas / unidades
_DRV = {"t": 0.0, "v": None}


def _drive_state(path, wait=1.5):
    """True = responde; False = respondeu que nao ha nada; None = nao respondeu a tempo (disco de rede desligado costuma demorar)."""
    res = []

    def chk():
        try:
            res.append(os.path.isdir(path))
        except OSError:
            res.append(False)

    th = threading.Thread(target=chk, daemon=True)
    th.start()
    th.join(wait)
    return res[0] if res else None


def list_drives():
    if _DRV["v"] is not None and time.time() - _DRV["t"] < 8:
        return _DRV["v"]
    drives = []
    if IS_WIN:
        import ctypes
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        names = {2: "Removível", 3: "Local", 4: "Rede", 5: "CD/DVD", 6: "RAM"}
        for i in range(26):
            if mask & (1 << i):
                L = chr(65 + i)
                t = ctypes.windll.kernel32.GetDriveTypeW(L + ":\\")
                unc = ""
                if t == 4:
                    buf = ctypes.create_unicode_buffer(1024)
                    sz = ctypes.c_ulong(1024)
                    if ctypes.windll.mpr.WNetGetConnectionW(L + ":", buf, ctypes.byref(sz)) == 0:
                        unc = buf.value
                st = _drive_state(L + ":\\") if t != 3 else True
                ok = (st is True) if t == 4 else (st is not False)  # externo/USB so fica cinza se responder "vazio" (ex.: leitor sem cartao)
                drives.append({"path": L + ":\\", "label": names.get(t, "Disco"), "unc": unc, "ok": ok})
    else:
        drives.append({"path": "/", "label": "Raiz", "unc": "", "ok": True})
    home = os.path.expanduser("~")
    drives.append({"path": home, "label": "Pasta pessoal", "unc": "", "ok": True})
    _DRV["t"], _DRV["v"] = time.time(), drives
    return drives


def api_browse(path):
    drives = list_drives()
    if not path:
        return {"path": "", "parent": None, "dirs": [], "drives": drives}
    if re.fullmatch(r"[A-Za-z]:", path):
        path += "\\"
    path = os.path.normpath(path)
    if not os.path.isdir(path):
        raise ApiError("Pasta nao encontrada: " + path)
    dirs = []
    try:
        with os.scandir(path) as it:
            for e in it:
                try:
                    if e.is_dir():
                        dirs.append(e.name)
                except OSError:
                    pass
    except OSError as e:
        raise ApiError("Sem acesso: " + str(e))
    dirs.sort(key=str.lower)
    parent = os.path.dirname(path)
    if os.path.normcase(parent) == os.path.normcase(path):
        parent = ""
    return {"path": path, "parent": parent, "dirs": dirs, "drives": drives}


import tempfile
# ----------------------------------------------------------------- temperatura e saude do disco (somente leitura)
# Tudo roda por PowerShell embutido (-EncodedCommand: nao existe arquivo .ps1 para alguem trocar antes de rodar
# como administrador). Os scripts so LEEM informacoes do Windows; a verificacao pesada usa "chkdsk /scan",
# que apenas examina o disco, sem corrigir nada. Os arquivos temporarios ficam numa pasta propria do programa.
import base64, uuid, atexit

TP = {"state": "off", "disk": None, "ts": 0, "note": ""}
HQ = {"state": "idle", "report": None, "elevated": None, "text": "", "cards": None}
HH = {"state": "idle", "drive": "", "progress": 0, "exit": None, "tail": "", "started": 0.0, "text": "", "phase": ""}
_CHK = {"unusable": False}
_HH_CANCEL = {"flag": False}
_SESS = {"dir": None}


def _run_dir():
    if _SESS["dir"] is None:
        base = os.path.join(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir(), "AntaresArcheo", "run")
        d = os.path.join(base, uuid.uuid4().hex[:10])
        os.makedirs(d, exist_ok=True)
        _SESS["dir"] = d
    return _SESS["dir"]


def _launch_ps(script, elevated):
    """Inicia o PowerShell com o script embutido. Retorna 'ok', 'negado' (usuario recusou o aviso do Windows) ou 'erro'."""
    if not IS_WIN:
        return "erro"
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    flags = 0x08000000  # CREATE_NO_WINDOW
    try:
        if not elevated:
            subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
                             creationflags=flags, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return "ok"
        cmd = ("try { $null = Start-Process powershell -Verb RunAs -WindowStyle Hidden -ArgumentList "
               "'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','%s'; 'OK' } catch { 'NEGADO' }" % enc)
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True, text=True,
                           timeout=300, creationflags=flags)
        return "ok" if (r.stdout or "").strip().endswith("OK") else "negado"
    except Exception:  # noqa
        return "erro"


_GUARD = "if((Get-Item -LiteralPath $d).Attributes -band [IO.FileAttributes]::ReparsePoint){exit}\n"

_PS_TEMP = r"""$ErrorActionPreference='SilentlyContinue'
$d='@@DIR@@'; $out=Join-Path $d 'temp.json'; $stop=Join-Path $d 'temp.stop'; $par=@@PID@@
""" + _GUARD + r"""while($true){
 if(Test-Path -LiteralPath $stop){break}
 if(-not (Get-Process -Id $par)){break}
 $disk=$null; $r=Get-PhysicalDisk|Get-StorageReliabilityCounter
 if($r){$t=($r|Measure-Object -Property Temperature -Maximum).Maximum; if($t -gt 0){$disk=[double]$t}}
 $j=@{disk=$disk;ts=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()}|ConvertTo-Json -Compress
 [IO.File]::WriteAllText($out,$j)
 Start-Sleep 3
}
"""

_PS_QUICK = r"""$ErrorActionPreference='SilentlyContinue'
$d='@@DIR@@'; $out=Join-Path $d 'quick.json'
""" + _GUARD + r"""$disks=@()
foreach($p in Get-PhysicalDisk){ $c=$p|Get-StorageReliabilityCounter
 $disks+=[pscustomobject]@{nome=[string]$p.FriendlyName;tipo=[string]$p.MediaType;saude=[string]$p.HealthStatus;status=(($p.OperationalStatus)-join ',');tamanho=[int64]$p.Size;temp=$c.Temperature;desgaste=$c.Wear;horas=$c.PowerOnHours;errosLeitura=$c.ReadErrorsTotal;errosEscrita=$c.WriteErrorsTotal;naoCorrigidos=$c.ReadErrorsUncorrected} }
$vols=@()
foreach($v in Get-CimInstance Win32_Volume){ if($v.DriveType -eq 3 -and $v.DriveLetter){ $vols+=[pscustomobject]@{letra=[string]$v.DriveLetter;sistema=[string]$v.FileSystem;tamanho=[int64]$v.Capacity;livre=[int64]$v.FreeSpace;sujo=[bool]$v.DirtyBitSet} } }
$elev=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$j=@{elevado=$elev;discos=$disks;volumes=$vols}|ConvertTo-Json -Depth 4 -Compress
[IO.File]::WriteAllText($out,$j)
"""

_PS_HEAVY = r"""$ErrorActionPreference='SilentlyContinue'
$d='@@DIR@@'; $drv='@@DRV@@'; $out=Join-Path $d 'chk.txt'; $st=Join-Path $d 'chk.json'; $cancel=Join-Path $d 'chk.cancel'
""" + _GUARD + r"""Remove-Item -LiteralPath $out,$st,$cancel -ErrorAction SilentlyContinue
[IO.File]::WriteAllText($st,'{"state":"running"}')
$p=Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\chkdsk.exe') -ArgumentList $drv,'/scan' -RedirectStandardOutput $out -WindowStyle Hidden -PassThru
while(-not $p.HasExited){
 if(Test-Path -LiteralPath $cancel){ Stop-Process -Id $p.Id -Force; [IO.File]::WriteAllText($st,'{"state":"cancelled"}'); exit }
 Start-Sleep 1
}
$p.WaitForExit()
$ec=$p.ExitCode; if($null -eq $ec){$ec=-1}
[IO.File]::WriteAllText($st,('{"state":"done","exit":'+$ec+'}'))
"""


def _oem_decode(b):
    try:
        import ctypes
        return b.decode("cp%d" % ctypes.windll.kernel32.GetOEMCP(), "replace")
    except Exception:  # noqa
        return b.decode("utf-8", "replace")


def _read_json(path):
    try:
        with open(path, "rb") as f:
            raw = f.read()
        return json.loads(raw.decode("utf-8-sig"))
    except Exception:  # noqa
        return None


# ---- temperatura em tempo real
def temp_start():
    if TP["state"] in ("asking", "on"):
        return
    TP.update(state="asking", disk=None, ts=0, note="")
    d = _run_dir()
    for n in ("temp.stop", "temp.json"):
        try:
            os.remove(os.path.join(d, n))
        except OSError:
            pass

    def work():
        r = _launch_ps(_PS_TEMP.replace("@@DIR@@", d.replace("'", "''")).replace("@@PID@@", str(os.getpid())), True)
        if r != "ok":
            TP.update(state="denied" if r == "negado" else "error", note="O Windows nao autorizou a leitura da temperatura." if r == "negado" else "Nao foi possivel iniciar a leitura.")
            return
        TP["state"] = "on"

    threading.Thread(target=work, daemon=True).start()


def temp_stop():
    if TP["state"] in ("off",):
        return
    try:
        open(os.path.join(_run_dir(), "temp.stop"), "w").close()
    except OSError:
        pass
    TP.update(state="off", disk=None, ts=0, note="")


def temp_status():
    if TP["state"] == "on":
        j = _read_json(os.path.join(_run_dir(), "temp.json"))
        if j:
            TP.update(disk=j.get("disk"), ts=j.get("ts") or 0)
    age = (time.time() - TP["ts"]) if TP["ts"] else None
    return {"state": TP["state"], "disk": TP["disk"], "age": age, "note": TP["note"]}


atexit.register(lambda: temp_stop())


# ---- verificacao leve (relatorio rapido de saude)
def _fmt_gb(b):
    return "%.0f GB" % (b / 1073741824.0) if b else "?"


def hq_cards(rep):
    """Resume o relatorio para os GRAFICOS: por disco (estado, vida util, temperatura, horas, erros) e por volume (espaco)."""
    def num(v):
        return v if isinstance(v, (int, float)) else None

    discos = []
    nivel = "ok"
    ordem = {"ok": 0, "unk": 0, "warn": 1, "bad": 2}

    def sobe(n):
        nonlocal nivel
        if ordem[n] > ordem[nivel]:
            nivel = n

    for d in rep.get("discos") or []:
        h = (d.get("saude") or "").lower()
        st = "ok" if h == "healthy" else "warn" if h == "warning" else "bad" if h == "unhealthy" else "unk"
        wear, temp = num(d.get("desgaste")), num(d.get("temp"))
        life = None if wear is None else max(0, min(100, 100 - wear))
        erros = (num(d.get("errosLeitura")) or 0) + (num(d.get("errosEscrita")) or 0)
        naoc = num(d.get("naoCorrigidos")) or 0
        sobe(st)
        if naoc > 0:
            sobe("bad")
        elif erros > 0:
            sobe("warn")
        if temp is not None and temp >= 55:
            sobe("warn")
        if life is not None and life < 20:
            sobe("warn")
        discos.append({"nome": d.get("nome") or "?", "tipo": d.get("tipo") or "?", "tamanho": d.get("tamanho") or 0, "status": st,
                       "saude": d.get("saude") or "?", "life": life, "temp": temp, "horas": num(d.get("horas")),
                       "errosLeitura": num(d.get("errosLeitura")), "errosEscrita": num(d.get("errosEscrita")), "naoCorrigidos": num(d.get("naoCorrigidos"))})
    volumes, notas = [], []
    for v in rep.get("volumes") or []:
        tot = v.get("tamanho") or 0
        usado = max(0, tot - (v.get("livre") or 0))
        pct = round(usado * 100.0 / tot) if tot else 0
        letra = (v.get("letra") or "").rstrip(":") + ":"
        volumes.append({"letra": letra, "sistema": v.get("sistema") or "?", "usado": usado, "tamanho": tot, "pct": pct, "sujo": bool(v.get("sujo"))})
        if v.get("sujo"):
            sobe("bad")
        if pct >= 90:
            notas.append("O volume %s está %d%% cheio: libere espaço para o PC não ficar lento." % (letra, pct))
    textos = {"ok": "Nenhum sinal de problema encontrado no disco.",
              "warn": "Há pontos que merecem atenção. Veja os detalhes acima e faça backup do que é importante.",
              "bad": "Há sinais de problema no disco. Faça backup dos arquivos importantes agora e rode a verificação pesada."}
    return {"discos": discos, "volumes": volumes, "notas": notas, "nivel": nivel, "veredito": textos[nivel],
            "elevado": bool(rep.get("elevado")), "quando": time.strftime("%d/%m/%Y %H:%M")}


def hq_format(rep):
    L = []
    for i, d in enumerate(rep.get("discos") or []):
        ok = (d.get("saude") or "").lower() == "healthy"
        L.append("%s Disco %d - %s (%s, %s)" % ("OK " if ok else "ATENCAO", i, d.get("nome") or "?", d.get("tipo") or "?", _fmt_gb(d.get("tamanho") or 0)))
        L.append("    Saude geral informada pelo Windows: %s (%s)" % (d.get("saude") or "?", d.get("status") or "?"))
        det = []
        if d.get("temp") is not None: det.append("temperatura %s C" % d["temp"])
        if d.get("desgaste") is not None: det.append("desgaste %s%%" % d["desgaste"])
        if d.get("horas") is not None: det.append("%s horas ligado" % d["horas"])
        if d.get("errosLeitura") is not None: det.append("erros de leitura: %s" % d["errosLeitura"])
        if d.get("errosEscrita") is not None: det.append("erros de escrita: %s" % d["errosEscrita"])
        if d.get("naoCorrigidos") is not None: det.append("nao corrigidos: %s" % d["naoCorrigidos"])
        L.append("    " + (" | ".join(det) if det else "(detalhes de temperatura, desgaste e erros indisponiveis sem administrador)"))
    for v in rep.get("volumes") or []:
        L.append("Volume %s (%s)  %s usados de %s  |  marcado como \"sujo\" (precisa de verificacao): %s" % (
            (v.get("letra") or "").rstrip(":") + ":", v.get("sistema") or "?", _fmt_gb((v.get("tamanho") or 0) - (v.get("livre") or 0)), _fmt_gb(v.get("tamanho") or 0), "SIM" if v.get("sujo") else "nao"))
    bad = any((d.get("saude") or "").lower() != "healthy" for d in rep.get("discos") or [])
    dirty = any(v.get("sujo") for v in rep.get("volumes") or [])
    bad_err = any((d.get("naoCorrigidos") or 0) > 0 or (d.get("errosLeitura") or 0) > 0 for d in rep.get("discos") or [])
    if bad or dirty or bad_err:
        L.append("\nRESULTADO: ha sinais que merecem atencao (veja acima). Faca backup dos arquivos importantes e rode a verificacao pesada.")
    else:
        L.append("\nRESULTADO: nenhum sinal de problema encontrado.")
    if not rep.get("elevado"):
        L.append("(Sem administrador: so o status geral foi lido.)")
    return "\n".join(L)


def hq_start():
    if HQ["state"] in ("asking", "running"):
        return
    HQ.update(state="asking", report=None, elevated=None, text="", cards=None)
    d = _run_dir()
    outp = os.path.join(d, "quick.json")

    def work():
        script = _PS_QUICK.replace("@@DIR@@", d.replace("'", "''"))
        try:
            os.remove(outp)
        except OSError:
            pass
        r = _launch_ps(script, True)
        if r != "ok":  # recusou o aviso do Windows: relatorio basico, sem administrador
            _launch_ps(script, False)
        HQ["state"] = "running"
        t0 = time.time()
        while time.time() - t0 < 120:
            j = _read_json(outp)
            if j:
                HQ.update(state="done", report=j, elevated=bool(j.get("elevado")), text=hq_format(j), cards=hq_cards(j))
                return
            time.sleep(1)
        HQ.update(state="error", text="A verificacao nao respondeu a tempo.")

    threading.Thread(target=work, daemon=True).start()


# ---- verificacao pesada: chkdsk /scan (so examina). Se o chkdsk nao puder examinar o volume neste PC
# (acontece quando um driver bloqueia o acesso direto e ele enxerga o disco como "RAW"), faz um TESTE DE LEITURA
# de todos os arquivos (somente leitura, sem administrador).
def _is_disk_error(e):
    return getattr(e, "winerror", None) in (23, 27, 30, 1117, 1392, 1393)  # CRC, setor, falha de leitura, E/S, disco/arquivo corrompido


def _read_test(drive, root=None):
    root = root or (drive + "\\")
    try:
        total = max(1, shutil.disk_usage(root).used)
    except OSError:
        total = 1
    HH.update(phase="leitura", progress=0, tail="")
    t_start = time.time()
    done_b = nfiles = skipped = 0
    bad = []
    stack = [root]
    last = 0.0
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            skipped += 1
            continue
        with it:
            for e in it:
                if _HH_CANCEL["flag"]:
                    return "cancelled", done_b, nfiles, skipped, bad
                try:
                    if e.is_symlink():
                        continue
                    st = e.stat(follow_symlinks=False)
                    attrs = getattr(st, "st_file_attributes", 0)
                    if stat.S_ISDIR(st.st_mode):
                        if not (attrs & 0x400):
                            stack.append(e.path)
                        continue
                    if attrs & (0x1000 | 0x40000 | 0x400000):  # so na nuvem: ler iria BAIXAR o arquivo
                        skipped += 1
                        continue
                    with open(e.path, "rb", buffering=0) as f:
                        while True:
                            b = f.read(1 << 20)
                            if not b:
                                break
                            done_b += len(b)
                            if _HH_CANCEL["flag"]:
                                return "cancelled", done_b, nfiles, skipped, bad
                            now = time.time()
                            if now - last > 1:
                                last = now
                                HH["progress"] = min(99, int(done_b * 100 / total))
                                el = max(1.0, now - t_start)
                                eta = int((total - done_b) / max(1.0, done_b / el) / 60) if done_b > 50 * 1048576 else None
                                HH["tail"] = "Lido: %.1f GB de ~%.0f GB | arquivos: %d | erros de leitura: %d | ignorados: %d%s" % (
                                    done_b / 1073741824.0, total / 1073741824.0, nfiles, len(bad), skipped,
                                    (" | faltam ~%d min" % eta) if eta is not None else "")
                    nfiles += 1
                except OSError as err:
                    if _is_disk_error(err):
                        bad.append(e.path)
                    else:
                        skipped += 1
    return "done", done_b, nfiles, skipped, bad


def hh_start(path):
    if HH["state"] in ("asking", "running"):
        return
    drive = (os.path.splitdrive(os.path.abspath(path or os.environ.get("SystemDrive", "C:")))[0] or "C:")[:2].upper()
    if not re.fullmatch(r"[A-Z]:", drive):
        HH.update(state="error", text="Escolha uma unidade local (como C:) para a verificacao pesada.")
        return
    _HH_CANCEL["flag"] = False
    HH.update(state="asking", drive=drive, progress=0, exit=None, tail="", started=time.time(), text="", phase="")
    d = _run_dir()

    def finish_read(note):
        res, done_b, nfiles, skipped, bad = _read_test(drive)
        if res == "cancelled":
            HH.update(state="cancelled", text="Verificacao cancelada.")
            return
        txt = note + "Teste de leitura concluido: %d arquivos lidos (%.1f GB), %d ignorados (sem acesso ou so na nuvem).\n" % (nfiles, done_b / 1073741824.0, skipped)
        if bad:
            txt += "ATENCAO: %d arquivo(s) nao puderam ser lidos por erro do disco. Faca backup agora. Exemplos:\n  %s" % (len(bad), "\n  ".join(bad[:10]))
        else:
            txt += "Nenhum erro de leitura encontrado."
        HH.update(state="done", progress=100, exit=1 if bad else 0, text=txt)

    def work():
        if not _CHK["unusable"]:
            r = _launch_ps(_PS_HEAVY.replace("@@DIR@@", d.replace("'", "''")).replace("@@DRV@@", drive), True)
            if r != "ok":
                HH.update(state="denied" if r == "negado" else "error", text="O Windows nao autorizou a verificacao." if r == "negado" else "Nao foi possivel iniciar a verificacao.")
                return
            HH.update(state="running", started=time.time(), phase="chkdsk")
            stp, txt = os.path.join(d, "chk.json"), os.path.join(d, "chk.txt")
            while True:
                time.sleep(2)
                try:
                    with open(txt, "rb") as f:
                        out = _oem_decode(f.read())
                except OSError:
                    out = ""
                if re.search(r"\bRAW\b", out):
                    _CHK["unusable"] = True
                    break
                pcts = re.findall(r"(\d{1,3})\s*%", out)
                if pcts:
                    HH["progress"] = min(100, int(pcts[-1]))
                HH["tail"] = "\n".join([ln for ln in out.replace("\r", "\n").split("\n") if ln.strip()][-28:])
                j = _read_json(stp)
                if j is None:  # arquivo de estado ainda incompleto
                    try:
                        raw = open(stp, "rb").read().decode("utf-8", "ignore")
                        if '"done"' in raw:
                            j = {"state": "done", "exit": None}
                    except OSError:
                        pass
                if j and j.get("state") == "done":
                    code = j.get("exit")
                    HH.update(state="done", exit=code, progress=100,
                              text=("Nenhum problema encontrado." if code == 0 else "O Windows relatou problemas ou nao concluiu (codigo %s). Se o disco for importante, faca backup antes de qualquer reparo." % code))
                    return
                if j and j.get("state") == "cancelled":
                    HH.update(state="cancelled", text="Verificacao cancelada.")
                    return
                if time.time() - HH["started"] > 6 * 3600:
                    HH.update(state="error", text="A verificacao demorou demais.")
                    return
        HH.update(state="running", phase="leitura", started=time.time(), progress=0)
        finish_read("O chkdsk nao consegue examinar este disco neste computador (ele aparece como RAW para a ferramenta, em geral por um driver de seguranca que bloqueia o acesso direto).\nFiz um teste de leitura de todos os arquivos no lugar.\n\n")

    threading.Thread(target=work, daemon=True).start()


def hh_cancel():
    _HH_CANCEL["flag"] = True
    if HH["state"] == "running":
        try:
            open(os.path.join(_run_dir(), "chk.cancel"), "w").close()
        except OSError:
            pass


# ----------------------------------------------------------------- abrir no Explorer (unica "acao": nada e alterado)
def _explorer_windows():
    import ctypes
    from ctypes import wintypes
    u = ctypes.windll.user32
    ENUM = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    found = []

    def cb(h, _l):
        cls = ctypes.create_unicode_buffer(64)
        u.GetClassNameW(h, cls, 64)
        if cls.value == "CabinetWClass" and u.IsWindowVisible(h):
            n = u.GetWindowTextLengthW(h)
            b = ctypes.create_unicode_buffer(n + 1)
            u.GetWindowTextW(h, b, n + 1)
            found.append((h, b.value))
        return True

    u.EnumWindows(ENUM(cb), 0)
    return found


def _explorer_handles():
    try:
        return {h for h, _t in _explorer_windows()}
    except Exception:  # noqa
        return set()


def _focus_explorer(hint, before=None):
    """Traz para a frente a janela do Explorer que ACABOU de abrir (nunca mexe nas que ja estavam abertas)."""
    import ctypes
    u = ctypes.windll.user32
    pick = None
    deadline = time.time() + 5
    while time.time() < deadline and not pick:
        wins = _explorer_windows()
        if before is not None:
            new = [h for h, _t in wins if h not in before]
            if new:
                pick = new[0]
        if not pick and hint:
            pick = next((h for h, t in wins if t.lower() == hint.lower()), None)
        if not pick:
            time.sleep(0.25)
    if not pick:
        return
    if u.IsIconic(pick):
        u.ShowWindow(pick, 9)  # SW_RESTORE
    u.keybd_event(0x12, 0, 0, 0)  # truque do ALT: libera o direito de trazer para a frente
    u.keybd_event(0x12, 0, 2, 0)
    u.SetForegroundWindow(pick)
    u.BringWindowToTop(pick)


def api_reveal_many(paths):
    """Abre o Explorer ja com os itens selecionados (uma janela por pasta)."""
    if not IS_WIN:
        raise ApiError("Disponivel apenas no Windows.")
    by_dir = {}
    for p in paths:
        p = os.path.normpath(p)
        if ST.root is None or not within(p, ST.root_path) or not os.path.lexists(p):
            continue
        by_dir.setdefault(os.path.dirname(p), []).append(p)
    if not by_dir:
        raise ApiError("Nenhum dos itens existe mais.")
    if len(by_dir) > 12:
        raise ApiError("Itens em %d pastas diferentes: selecione menos pastas por vez." % len(by_dir))

    def work():
        import ctypes
        sh = ctypes.windll.shell32
        ctypes.windll.ole32.CoInitializeEx(None, 2)
        sh.ILCreateFromPathW.restype = ctypes.c_void_p
        sh.ILCreateFromPathW.argtypes = [ctypes.c_wchar_p]
        sh.ILFree.argtypes = [ctypes.c_void_p]
        sh.SHOpenFolderAndSelectItems.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_ulong]
        sh.ILFindLastID.restype = ctypes.c_void_p
        sh.ILFindLastID.argtypes = [ctypes.c_void_p]
        for d, items in by_dir.items():
            before = _explorer_handles()
            parent = sh.ILCreateFromPathW(d)
            pidls = [x for x in (sh.ILCreateFromPathW(i) for i in items) if x]
            if parent and pidls:
                rel = [sh.ILFindLastID(x) for x in pidls]
                arr = (ctypes.c_void_p * len(rel))(*rel)
                sh.SHOpenFolderAndSelectItems(parent, len(rel), arr, 0)
            for x in pidls + ([parent] if parent else []):
                sh.ILFree(x)
            _focus_explorer(os.path.basename(d), before)
        ctypes.windll.ole32.CoUninitialize()

    threading.Thread(target=work, daemon=True).start()
    return {"folders": len(by_dir)}


def api_reveal(p, open_it=False):
    p = os.path.normpath(p)
    if ST.root is None or not within(p, ST.root_path) or not os.path.lexists(p):
        raise ApiError("Caminho invalido.")
    if open_it and not os.path.isdir(p):
        open_it = False  # arquivos nunca sao "abertos"/executados: so mostrados no Explorer
    if IS_WIN:
        if open_it:
            before = _explorer_handles()
            os.startfile(p)  # somente pastas
            threading.Thread(target=_focus_explorer, args=(os.path.basename(p), before), daemon=True).start()
        else:
            before = _explorer_handles()
            subprocess.Popen('explorer /select,"%s"' % p)
            threading.Thread(target=_focus_explorer, args=(os.path.basename(os.path.dirname(p)), before), daemon=True).start()
    elif sys.platform == "darwin":
        subprocess.Popen(["open", "-R", p] if not open_it else ["open", p])
    else:
        subprocess.Popen(["xdg-open", p if open_it else os.path.dirname(p)])
    return {}




# =============================================================================
#                              INTERFACE (NiceGUI)
# =============================================================================
def fmt(b):
    if b < 1024:
        return "%d B" % b
    for u in ("KB", "MB", "GB", "TB", "PB"):
        b /= 1024.0
        if b < 1024 or u == "PB":
            return (("%.0f" if b >= 100 else "%.1f" if b >= 10 else "%.2f") % b).replace(".", ",") + " " + u


def fdate(t):
    return time.strftime("%d/%m/%Y", time.localtime(t)) if t else ""


def esc(s):
    return _html.escape(str(s))


def pct_txt(v):
    return ("%.1f" % v).replace(".", ",") + "%"


PALS = {
    # a PRIMEIRA cor e a do item mais pesado: tons mais escuros = mais pesado, mais claros = mais leve
    "Oceano": ["#8b5cf6", "#3b82f6", "#22d3ee"],
    "Pôr do sol": ["#7e22ce", "#e11d48", "#f97316", "#fde047"],
    "Floresta": ["#0f766e", "#22c55e", "#bef264"],
    "Neon": ["#4ade80", "#22d3ee", "#f0abfc"],
    "Vulcão": ["#9b1c1c", "#c2410c", "#f97316", "#fef08a"],
    "Uva": ["#3730a3", "#a855f7", "#f9a8d4"],
    "Gelo": ["#1e40af", "#38bdf8", "#bae6fd"],
    "Personalizado": [],
}
PREFS_FILE = os.path.join(APPDIR, "prefs.json")
CATS_LIST = ["", "Vídeos", "Imagens", "Áudio", "Documentos", "Compactados", "Imagens de disco / Instaladores",
             "Programas e bibliotecas", "Código e dados de dev", "Bancos de dados e backups", "Outros"]


class G:  # estado compartilhado (programa de uso local, um usuario)
    light = False  # Modo leve: 1 leitura por vez e prioridade baixa
    temp_on = False
    hh_open = False
    warned = set()
    fdirty = False
    ftimer = None
    fmode = "hide_files"
    cur = None
    data = None
    tab = "folder"
    chart = "donut"
    pal = "Oceano"
    c1 = "#a855f7"  # cor do item mais pesado (mais escura)
    c2 = "#22d3ee"  # cor do item mais leve (mais clara)
    sel = {}        # chave da tabela -> {caminho: tamanho}
    tables = {}
    was_scanning = False
    dup_was = False
    dup_min = 1.0
    dup_shown = 40
    dups = None
    sim = None
    sim_min = 5.0
    types = None
    files = {"min": None, "q": "", "ext": "", "older": None, "cat": "", "res": None}
    native = False


def load_prefs():
    try:
        with open(PREFS_FILE, encoding="utf-8") as f:
            d = json.load(f)
        G.pal = d.get("pal", G.pal) if d.get("pal") in PALS else G.pal
        G.c1, G.c2 = d.get("c1", G.c1), d.get("c2", G.c2)
        G.chart = d.get("chart", G.chart) if d.get("chart") in ("donut", "hbar", "vbar", "tm") else G.chart
        G.light = bool(d.get("light", False))
    except Exception:  # noqa
        pass


def save_prefs():
    try:
        os.makedirs(APPDIR, exist_ok=True)
        with open(PREFS_FILE, "w", encoding="utf-8") as f:
            json.dump({"pal": G.pal, "c1": G.c1, "c2": G.c2, "chart": G.chart, "light": G.light}, f)
    except Exception:  # noqa
        pass


load_prefs()


def stops():
    return [G.c1, G.c2] if G.pal == "Personalizado" else PALS[G.pal]


def _rgb(h):
    h = h.lstrip("#")
    return [int(h[i:i + 2], 16) for i in (0, 2, 4)]


def color_at(i, n):
    st = stops()
    t = 0 if n <= 1 else i / (n - 1)
    x = t * (len(st) - 1)
    k = min(int(x), len(st) - 2)
    f = x - k
    a, b = _rgb(st[k]), _rgb(st[k + 1])
    return "#%02x%02x%02x" % tuple(round(a[j] + (b[j] - a[j]) * f) for j in range(3))


def grad_css():
    return "linear-gradient(90deg,%s)" % ",".join(stops())


def status():
    return {"scanning": ST.scanning, "files": ST.files, "dirs": ST.dirs, "bytes": ST.bytes_, "errors": ST.errors, "threads": ST.threads, "kind": ST.kind, "light": ST.light,
            "current": ST.current, "root": ST.root_path, "scan_id": ST.scan_id, "disk": ST.disk,
            "elapsed": (time.time() - ST.started) if ST.scanning else ST.elapsed}


# ------------------------------------------------------------------ selecao
def sel_paths():
    out = {}
    for d in G.sel.values():
        out.update(d)
    return out


def _flt_file():
    return os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "AntaresArcheo", "filtros.json")


def flt_load():
    try:
        with open(_flt_file(), encoding="utf-8") as fh:
            flt_set(json.load(fh))
    except (OSError, ValueError):
        pass


def flt_save():
    try:
        os.makedirs(os.path.dirname(_flt_file()), exist_ok=True)
        with open(_flt_file(), "w", encoding="utf-8") as fh:
            json.dump(FLT, fh)
    except OSError:
        pass


flt_load()


def ffields(x):
    """Aviso 'contem .clip' (pasta) ou 'marcado .clip' (arquivo) vindo dos filtros."""
    h = x.get("has") or []
    t = ""
    if h:
        t = "contém " + " ".join(i["ext"] + (" ×%d" % i["n"] if i["n"] > 1 else "") for i in h[:3]) + (" …" if len(h) > 3 else "")
    if x.get("mk"):
        t = "marcado " + x["mk"]
    return {"hs": t, "hstip": ", ".join("%s (%d)" % (i["ext"], i["n"]) for i in h)}


CHART_OPTS = [("donut", "donut_large", "Rosca"), ("hbar", "align_horizontal_left", "Barras horizontais"),
              ("vbar", "bar_chart", "Barras verticais"), ("tm", "grid_view", "Treemap")]


@ui.refreshable
def chart_picker(on_pick):
    with ui.button_group().props("unelevated"):
        for k, ic, t in CHART_OPTS:
            ui.button(t, icon=ic, on_click=lambda k=k: on_pick(k)).props("no-caps " + ("color=primary" if G.chart == k else "color=grey-9"))


def wfields(w):
    """Campos extras de uma linha de tabela: nivel (w), selo e explicacao do item do Windows."""
    if not w:
        return {"w": "", "wlabel": "", "wtip": ""}
    return {"w": w["n"], "wlabel": WIN_LBL[w["n"]], "wtip": "%s: %s" % (w["t"], w["d"])}


def _ok_rows(rows):
    ok = [r for r in rows if not r.get("w")]
    fora = len(rows) - len(ok)
    if fora:
        ui.notify("%d item(ns) do Windows, de programas ou dados do sistema ficaram de fora da seleção, de propósito." % fora, type="warning")
    return ok


def _on_select(key, e):
    t = G.tables.get(key)
    rows = list(e.selection)
    if any(r.get("w") == "windows" for r in rows):  # itens do Windows NAO podem ser selecionados
        rows = [r for r in rows if r.get("w") != "windows"]
        ui.notify("Itens do WINDOWS não podem ser selecionados: são do sistema, cuidado ao manuseá-los.", type="negative")
        if t is not None:
            t.selected.clear()
            t.selected.extend(rows)
            t.update()
    novos = [r for r in rows if r.get("w") in ("programa", "dados") and r["path"] not in G.warned]
    if novos:
        ui.notify("%s. Isso é de programas/dados do sistema: cuidado ao manusear." % novos[0]["wtip"].split(": ", 1)[0], type="warning")
        G.warned.update(r["path"] for r in novos)
    set_sel(key, rows)


def set_sel(key, rows):
    G.sel[key] = {r["path"]: r.get("size", 0) for r in rows}
    sel_bar.refresh()


def clear_selection():
    G.sel.clear()
    for t in list(G.tables.values()):
        try:
            t.selected.clear()
            t.update()
        except Exception:  # noqa
            pass
    sel_bar.refresh()


def _apply_selection(t, rows):
    keys = {r["path"] for r in rows}
    t.selected.clear()
    t.selected.extend([r for r in t.rows if r["path"] in keys])
    t.update()


def select_all(key):
    t = G.tables.get(key)
    if t is not None:
        rows = _ok_rows(t.rows)
        _apply_selection(t, rows)
        set_sel(key, rows)


def select_rows(key, rows):
    t = G.tables.get(key)
    if t is not None:
        rows = _ok_rows(rows)
        _apply_selection(t, rows)
        set_sel(key, rows)


# ------------------------------------------------------------------ dialogos
async def confirm(title, body="", ok="OK", cancel="Cancelar"):
    with ui.dialog() as d, ui.card().classes("w-[520px] max-w-full"):
        ui.label(title).classes("text-h6")
        if body:
            ui.label(body).classes("whitespace-pre-wrap")
        with ui.row().classes("w-full justify-end"):
            ui.button(cancel, on_click=lambda: d.submit(False)).props("flat")
            ui.button(ok, on_click=lambda: d.submit(True))
    r = await d
    d.delete()
    return bool(r)


async def info_dialog(title, text):
    with ui.dialog() as d, ui.card().classes("w-[680px] max-w-full"):
        ui.label(title).classes("text-h6")
        ui.label(text).classes("whitespace-pre-wrap").style("font-family:Consolas,monospace;font-size:13px")
        with ui.row().classes("w-full justify-end"):
            ui.button("OK", on_click=lambda: d.submit(True)).props("color=primary")
    await d
    d.delete()


def open_picker(title, start, on_pick, ok_label="Analisar esta pasta"):
    st = {"cur": "", "parent": None}
    with ui.dialog() as dlg, ui.card().classes("w-[780px] max-w-full"):
        ui.label(title).classes("text-h6")
        with ui.row().classes("w-full items-center no-wrap"):
            up = ui.button(icon="arrow_upward", on_click=lambda: go(st["parent"] or "")).props("flat round")
            up.tooltip("Subir")
            inp = ui.input().classes("grow").props("dense outlined")
            inp.on("keydown.enter", lambda: go(inp.value))
            ui.button("Ir", on_click=lambda: go(inp.value))
        drives = ui.row().classes("gap-1")
        lst = ui.scroll_area().classes("w-full border").style("height:320px")
        ui.label("Dica: dá para digitar também caminhos de rede, como \\\\servidor\\pasta").classes("text-caption text-grey")
        with ui.row().classes("w-full justify-end"):
            ui.button("Cancelar", on_click=dlg.close).props("flat")
            okb = ui.button(ok_label, on_click=lambda: (dlg.close(), on_pick(st["cur"])))

    def go(path):
        try:
            r = api_browse(path or "")
        except ApiError as e:
            ui.notify(str(e), type="negative")
            return
        st["cur"], st["parent"] = r["path"], r["parent"]
        inp.value = r["path"]
        okb.set_enabled(bool(r["path"]))
        drives.clear()
        with drives:
            for d in r["drives"]:
                lab = d["path"] + "  " + d["label"] + (" · " + d["unc"] if d["unc"] else "")
                if d.get("ok", True):
                    ui.button(lab, on_click=lambda p=d["path"]: go(p)).props("dense outline no-caps size=sm")
                else:
                    ui.button(lab + " · indisponível").props("dense outline no-caps size=sm disable").tooltip("Indisponível: esta unidade não respondeu agora")
        lst.clear()
        with lst:
            if not r["dirs"]:
                ui.label("(sem subpastas)" if r["path"] else "Escolha uma unidade acima").classes("text-grey q-pa-md")
            for dn in r["dirs"]:
                with ui.item(on_click=lambda dn=dn: go(os.path.join(r["path"], dn))).classes("cursor-pointer"):
                    with ui.item_section().props("avatar"):
                        ui.icon("folder")
                    with ui.item_section():
                        ui.item_label(dn)

    go(start if start and os.path.isdir(start) else "")
    dlg.on("hide", lambda e: ui.timer(0.5, dlg.delete, once=True))
    dlg.open()


# ------------------------------------------------------------------ acoes (so leitura)
def do_reveal(p, open_it=False):
    try:
        api_reveal(p, open_it)
    except ApiError as e:
        ui.notify(str(e), type="warning")


async def open_selected():
    paths = list(sel_paths().keys())
    dirs = {os.path.dirname(p) for p in paths}
    if len(dirs) > 6 and not await confirm("Abrir %d janelas do Explorer?" % len(dirs),
                                           "Os itens estão em %d pastas diferentes; vou abrir uma janela por pasta, com os itens já selecionados." % len(dirs), "Abrir"):
        return
    try:
        api_reveal_many(paths)
    except ApiError as e:
        ui.notify(str(e), type="warning")


def copy_paths():
    ui.clipboard.write("\r\n".join(sel_paths().keys()))
    ui.notify("%d caminho(s) copiado(s)." % len(sel_paths()), type="positive")


def navigate(path):
    try:
        G.data = api_tree(path)
    except ApiError as e:
        ui.notify(str(e), type="negative")
        return
    G.cur = path
    G.dups = G.sim = G.types = None  # resultados das abas pertencem a UMA pasta: ao trocar de pasta, recalcular
    G.files["res"] = None
    G.files["min"] = None
    G.dup_shown = 40
    G.sel.clear()
    G.tables.clear()
    sel_bar.refresh()
    main_view.refresh()


def go_up():
    if G.data and len(G.data["crumbs"]) > 1:
        navigate(G.data["crumbs"][-2]["path"])


def reset_caches():
    G.dups = G.sim = G.types = None
    G.files["res"] = None
    G.files["min"] = None
    G.sel.clear()
    G.tables.clear()


def after_scan():
    if ST.root is not None:
        reset_caches()
        navigate(ST.root_path)
    sel_bar.refresh()
    progress_panel.refresh(None)


# ------------------------------------------------------------------ graficos
def make_items(children, maxn, total_hint=None):
    ch = [c for c in children if c["size"] > 0]
    tot = sum(c["size"] for c in ch) or 1
    if len(ch) <= maxn:
        its = [dict(c, label=c.get("name", c.get("label"))) for c in ch]
    else:
        its = [dict(c, label=c.get("name", c.get("label"))) for c in ch[:maxn - 1]]
        rest = ch[maxn - 1:]
        its.append({"label": "Outros (%d itens)" % len(rest), "size": sum(c["size"] for c in rest),
                    "nfiles": sum(c.get("nfiles", 0) for c in rest), "other": True, "isdir": None})
    n = len(its) - (1 if its and its[-1].get("other") else 0)
    for i, it in enumerate(its):
        it["color"] = "#5b6480" if it.get("other") else color_at(i, n)
        it["pct"] = it["size"] / tot * 100
        extra = ""
        if it.get("isdir"):
            extra = "<br/>%d arquivos" % it.get("nfiles", 0)
        if it.get("path"):
            extra += "<br/><span style='color:#999'>%s</span>" % esc(it["path"])
        if it.get("win"):
            extra += "<br/><b style='color:#fca5a5'>%s: %s</b><br/><span style='color:#999'>%s</span>" % (WIN_LBL[it["win"]["n"]], esc(it["win"]["t"]), esc(it["win"]["d"]))
        it["tt"] = "<b>%s</b><br/>%s · %s%s" % (esc(it["label"]), fmt(it["size"]), pct_txt(it["pct"]), extra)
        it["lab"] = "%s  (%s)" % (fmt(it["size"]), pct_txt(it["pct"]))
    return its, tot


def chart_options(its, tot, kind):
    tooltip = {"trigger": "item", "backgroundColor": "#000", "borderColor": "#333", "textStyle": {"color": "#eee"},
               "confine": True, ":formatter": "p => p.data.tt"}
    base = {"backgroundColor": "transparent", "animationDuration": 500, "tooltip": tooltip}
    if kind == "donut":
        base["tooltip"] = {"trigger": "item", "backgroundColor": "transparent", "borderWidth": 0, "padding": 0, "transitionDuration": 0,
                           "extraCssText": "box-shadow:none;", "appendToBody": False,
                           ":position": "(pt, p, dom, rect, size) => [size.viewSize[0] / 2 - size.contentSize[0] / 2, size.viewSize[1] / 2 - size.contentSize[1] / 2]",
                           ":formatter": "p => '<div style=\"display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;width:176px;height:176px;border-radius:50%;background:#141414;pointer-events:none\">"
                                         "<div style=\"font-size:32px;font-weight:700;color:#fff;line-height:1.1\">' + p.percent.toFixed(1).replace('.', ',') + '%</div>"
                                         "<div style=\"color:#ccc;font-size:13px;margin-top:4px\">' + (p.name.length > 20 ? p.name.slice(0, 19) + '…' : p.name) + '</div>"
                                         "<div style=\"color:#8f98b3;font-size:12px\">' + p.data.sz + '</div>' + (p.data.wl ? '<div style=\"color:#fca5a5;font-size:11px;font-weight:700;margin-top:3px\">' + p.data.wl + '</div>' : '') + '</div>'"}
        base["series"] = [{
            "type": "pie", "radius": ["54%", "84%"], "center": ["50%", "50%"], "avoidLabelOverlap": False,
            "itemStyle": {"borderColor": "#141414", "borderWidth": 2, "borderRadius": 5},
            "label": {"show": True, "position": "inside", "color": "#fff", "fontWeight": "bold", "fontSize": 12,
                      "textBorderColor": "rgba(0,0,0,.5)", "textBorderWidth": 3,
                      ":formatter": "p => p.percent >= 4 ? p.percent.toFixed(p.percent < 10 ? 1 : 0).replace('.', ',') + '%' : ''"},
            "labelLine": {"show": False},
            "emphasis": {"scale": True, "scaleSize": 7, "label": {"show": False}},
            "data": [{"name": it["label"], "value": it["size"], "tt": it["tt"], "sz": fmt(it["size"]), "wl": WIN_LBL[it["win"]["n"]] if it.get("win") else "", "itemStyle": {"color": it["color"]}} for it in its],
        }]
        base["graphic"] = [{"type": "text", "left": "center", "top": "center", "silent": True,
                            "style": {"text": "100%\n" + fmt(tot), "fill": "#fff", "font": "bold 30px Segoe UI, sans-serif",
                                      "textAlign": "center", "lineHeight": 38}}]
    elif kind == "hbar":
        base["grid"] = {"left": 8, "right": 150, "top": 6, "bottom": 6, "containLabel": True}
        base["xAxis"] = {"type": "value", "show": False}
        base["yAxis"] = {"type": "category", "inverse": True, "data": [it["label"] for it in its],
                         "axisLine": {"show": False}, "axisTick": {"show": False},
                         "axisLabel": {"color": "#ccc", "width": 190, "overflow": "truncate"}}
        base["series"] = [{"type": "bar", "barWidth": "62%", "label": {"show": True, "position": "right", "color": "#ddd", ":formatter": "p => p.data.lab"},
                           "data": [{"value": it["size"], "tt": it["tt"], "lab": it["lab"],
                                     "itemStyle": {"color": it["color"], "borderRadius": [0, 7, 7, 0]}} for it in its]}]
    elif kind == "vbar":
        base["grid"] = {"left": 10, "right": 10, "top": 44, "bottom": 8, "containLabel": True}
        base["yAxis"] = {"type": "value", "show": False}
        base["xAxis"] = {"type": "category", "data": [it["label"] for it in its], "axisLine": {"lineStyle": {"color": "#333"}},
                         "axisTick": {"show": False}, "axisLabel": {"color": "#bbb", "interval": 0, "rotate": 28, "width": 110, "overflow": "truncate"}}
        base["series"] = [{"type": "bar", "barWidth": "58%",
                           "label": {"show": True, "position": "top", "color": "#ddd", "fontSize": 11, ":formatter": "p => p.data.lab.replace('  ', '\\n')"},
                           "data": [{"value": it["size"], "tt": it["tt"], "lab": it["lab"],
                                     "itemStyle": {"color": it["color"], "borderRadius": [7, 7, 0, 0]}} for it in its]}]
    else:  # treemap
        base["series"] = [{"type": "treemap", "roam": False, "nodeClick": False, "breadcrumb": {"show": False},
                           "left": 0, "right": 0, "top": 0, "bottom": 0,
                           "label": {"show": True, "color": "#fff", "fontSize": 12, "overflow": "truncate",
                                     "textShadowColor": "rgba(0,0,0,.6)", "textShadowBlur": 3,
                                     ":formatter": "p => p.name + '\\n' + p.data.lab"},
                           "itemStyle": {"borderColor": "#141414", "borderWidth": 2, "gapWidth": 2, "borderRadius": 6},
                           "data": [{"name": it["label"], "value": it["size"], "tt": it["tt"], "lab": it["lab"],
                                     "itemStyle": {"color": it["color"]}} for it in its]}]
    return base


def draw_chart(its, tot, kind, on_click):
    if not its:
        ui.label("Nada para mostrar aqui.").classes("text-grey")
        return
    byname = {it["label"]: it for it in its}
    h = {"donut": 380, "vbar": 400, "tm": 460}.get(kind, max(len(its) * 34 + 20, 220))

    def clicked(e):
        it = byname.get(e.name)
        if it is not None and not it.get("other"):
            on_click(it)

    if kind == "donut":
        with ui.row().classes("w-full no-wrap items-center gap-6"):
            ui.echart(chart_options(its, tot, kind), on_point_click=clicked).style("height:%dpx;width:460px;flex:none" % h)
            with ui.scroll_area().classes("grow").style("height:%dpx" % h):
                for it in its:
                    with ui.row().classes("legend-row items-center no-wrap w-full gap-2").on("click", lambda it=it: it.get("other") or on_click(it)):
                        ui.element("div").classes("swatch").style("background:%s" % it["color"])
                        if it.get("win"):
                            ui.icon("shield", size="xs").style("color:#fca5a5")
                        ui.label(it["label"]).classes("grow ellipsis")
                        ui.label(fmt(it["size"])).classes("text-grey")
                        ui.label(pct_txt(it["pct"])).classes("text-bold").style("width:62px;text-align:right")
    else:
        ui.echart(chart_options(its, tot, kind), on_point_click=clicked).classes("w-full").style("height:%dpx" % h)


# ------------------------------------------------------------------ tabelas
ACT_SLOT = """<q-td :props="props" class="text-right" style="white-space:nowrap">
<q-btn flat dense round size="sm" icon="folder_open" @click="() => $parent.$emit('reveal', props.row)"><q-tooltip>Mostrar no Explorer</q-tooltip></q-btn>
<q-btn v-if="props.row.isdir" flat dense round size="sm" icon="open_in_new" @click="() => $parent.$emit('openf', props.row)"><q-tooltip>Abrir a pasta</q-tooltip></q-btn></q-td>"""
NAME_DIR_SLOT = """<q-td :props="props"><span :class="props.row.isdir ? 'nm dir' : 'nm'" @click="() => props.row.isdir && $parent.$emit('nav', props.row)"><q-icon :name="props.row.isdir ? 'folder' : 'description'" size="18px" class="q-mr-xs"/>{{ props.row.name }}</span> <span v-if="props.row.w" :class="'wb ' + props.row.w" :title="props.row.wtip"><q-icon name="shield" size="12px"/> {{ props.row.wlabel }}</span> <span v-if="props.row.hs" class="wb hasb" :title="props.row.hstip"><q-icon name="warning_amber" size="12px"/> {{ props.row.hs }}</span>
<div class="minibar" :style="{width: props.row.bar + '%', background: props.row.color}"></div></q-td>"""
NAME_FILE_SLOT = """<q-td :props="props"><q-icon name="description" size="18px" class="q-mr-xs"/>{{ props.row.name }} <span v-if="props.row.w" :class="'wb ' + props.row.w" :title="props.row.wtip"><q-icon name="shield" size="12px"/> {{ props.row.wlabel }}</span> <span v-if="props.row.hs" class="wb hasb" :title="props.row.hstip"><q-icon name="warning_amber" size="12px"/> {{ props.row.hs }}</span><div class="path">{{ props.row.folder }}</div></q-td>"""
NAME_PATH_SLOT = """<q-td :props="props"><span class="path" style="color:#e8e8e8">{{ props.row.path }}</span> <span v-if="props.row.w" :class="'wb ' + props.row.w" :title="props.row.wtip"><q-icon name="shield" size="12px"/> {{ props.row.wlabel }}</span> <span v-if="props.row.hs" class="wb hasb" :title="props.row.hstip"><q-icon name="warning_amber" size="12px"/> {{ props.row.hs }}</span></q-td>"""


def col(name, label, align="left", sortable=True, field=None):
    return {"name": name, "label": label, "field": field or name, "align": align, "sortable": sortable}


def make_table(key, rows, cols, name_slot, pagination=50, default_sort=None, filterable=False):
    pag = {"rowsPerPage": pagination}
    if default_sort:
        pag.update({"sortBy": default_sort, "descending": True})
    t = ui.table(rows=rows, columns=cols, row_key="path", selection="multiple", pagination=pag,
                 on_select=lambda e, k=key: _on_select(k, e)).classes("w-full dk-table").props("flat dense")
    t.add_slot("body-cell-name", name_slot)
    t.add_slot("body-cell-size", """<q-td :props="props" class="text-right"><b>{{ props.row.size_txt }}</b></q-td>""")
    t.add_slot("body-cell-pct", """<q-td :props="props" class="text-right">{{ props.row.pct_txt }}</q-td>""")
    t.add_slot("body-cell-files", """<q-td :props="props" class="text-right">{{ props.row.isdir ? props.row.files_txt : '' }}</q-td>""")
    t.add_slot("body-cell-mtime", """<q-td :props="props" class="text-right text-grey">{{ props.row.mtime_txt }}</q-td>""")
    t.add_slot("body-cell-act", ACT_SLOT)
    t.on("reveal", lambda e: do_reveal(e.args["path"]))
    t.on("openf", lambda e: do_reveal(e.args["path"], True))
    t.on("nav", lambda e: navigate(e.args["path"]))
    G.tables[key] = t
    return t


def lazy(compute, render):
    box = ui.column().classes("w-full")
    with box:
        with ui.row().classes("items-center gap-3"):
            ui.spinner(size="md")
            ui.label("Calculando…").classes("text-grey")

    async def go():
        try:
            res = await run.io_bound(compute)
        except ApiError as e:
            box.clear()
            with box:
                ui.label(str(e)).classes("text-negative")
            return
        box.clear()
        with box:
            render(res)

    ui.timer(0.05, go, once=True)


# ------------------------------------------------------------------ abas
FMODES = [("hide_files", "visibility_off", "Esconder arquivos", "Não mostrar arquivos destes tipos. Eles somem das listas e das pastas."),
          ("hide_dirs", "block", "Esconder pastas", "Não mostrar pastas que contenham estes tipos, em qualquer nível. Assim você nem vê as pastas que têm coisa sua dentro e não corre o risco de mexer nelas sem querer."),
          ("warn", "warning_amber", "Só avisar", "A pasta continua aparecendo, mas com o aviso \"contém .clip\" para você saber o que tem lá dentro."),
          ("only", "gps_fixed", "Mostrar só estes", "Só aparecem arquivos destes tipos e as pastas que têm algum deles dentro.")]
FCAT = [("Planilhas e dados", [".csv", ".xlsx", ".xls", ".ods", ".tsv", ".json", ".xml"]),
        ("Documentos", [".docx", ".doc", ".pdf", ".txt", ".odt", ".rtf", ".pptx", ".md"]),
        ("Arte e design", [".clip", ".psd", ".kra", ".xcf", ".ai", ".blend", ".sai", ".fig"]),
        ("Imagens", [".png", ".jpg", ".jpeg", ".gif", ".webp", ".tiff", ".heic", ".raw"]),
        ("Código", [".py", ".js", ".ts", ".sql", ".ipynb", ".cpp", ".cs", ".java", ".html"]),
        ("Bancos de dados e backups", [".db", ".sqlite", ".mdb", ".accdb", ".bak"]),
        ("Projetos de vídeo e áudio", [".prproj", ".aep", ".drp", ".als", ".flp"]),
        ("Vídeos e músicas", [".mp4", ".mkv", ".mov", ".avi", ".mp3", ".wav", ".flac"]),
        ("Senhas e chaves", [".kdbx", ".pem", ".key", ".pfx", ".ppk"])]


async def flt_flush():
    """Aplica os filtros aos dados. Roda em segundo plano, um instante depois do último clique (a tela nunca espera por isso)."""
    if not G.fdirty:
        return
    G.fdirty = False
    await run.io_bound(flt_prepare)
    G.dups = G.sim = G.types = None
    G.files["res"] = None
    G.sel.clear()
    if G.cur and G.data is not None:
        try:
            G.data = await run.io_bound(api_tree, G.cur)
        except ApiError:
            pass
    sel_bar.refresh()


def flt_touch():
    flt_save()
    G.fdirty = True
    if G.ftimer is not None:
        G.ftimer.cancel()
    G.ftimer = ui.timer(0.8, flt_flush, once=True)


def tab_flt():
    tog, mode_btn = {}, {}

    def cur():
        return FLT[G.fmode]

    def put(lst):
        flt_set({**FLT, G.fmode: lst})
        flt_touch()
        paint()

    def toggle(e, on=None):
        lst = list(cur())
        if on is None:
            on = e not in lst
        if on and e not in lst:
            lst.append(e)
        if not on and e in lst:
            lst.remove(e)
        put(lst)

    def add_text(txt):
        lst = list(cur())
        for x in re.split(r"[\s,;]+", str(txt or "")):
            x = _norm_ext(x)
            if x and x not in lst:
                lst.append(x)
        put(lst)

    def pick_mode(k):
        G.fmode = k
        paint()

    def paint():
        chips.clear()
        with chips:
            if not cur():
                ui.label("nenhum tipo escolhido").classes("text-caption text-grey")
            for e in cur():
                ui.chip(e, removable=True).props("dense").on("remove", lambda _e=None, e=e: toggle(e, False))
        on_set = set(cur())
        for e, b in tog.items():
            if e in on_set:
                b.props("color=positive unelevated", remove="outline")
            else:
                b.props("color=grey-5 outline", remove="unelevated")
        for k, b in mode_btn.items():
            n = len(FLT[k])
            nome = [m for m in FMODES if m[0] == k][0][2]
            b.set_text("%s (%d)" % (nome, n))
            if k == G.fmode:
                b.props("color=primary unelevated", remove="outline")
            else:
                b.props("color=grey-5 outline", remove="unelevated")
        desc.set_text([m for m in FMODES if m[0] == G.fmode][0][3])

    with ui.card().classes("w-full"):
        ui.label("Estes filtros só mudam o que aparece: o programa nunca altera seus arquivos. Valem em todas as abas e ficam salvos neste computador. "
                 "Escolha primeiro o que fazer, depois clique nos tipos que quiser (ou digite o seu).").classes("text-caption text-grey")
        with ui.row().classes("gap-2").style("margin-top:10px"):
            for k, ic, nome, _d in FMODES:
                mode_btn[k] = ui.button(nome, icon=ic, on_click=lambda k=k: pick_mode(k)).props("no-caps")
        desc = ui.label("").classes("text-caption text-grey")
        ui.label("Tipos escolhidos nesta regra").classes("text-subtitle2").style("margin-top:12px")
        chips = ui.row().classes("gap-2 items-center").style("min-height:34px")
        with ui.row().classes("items-center gap-2").style("margin:6px 0 14px"):
            ui.label("Não achou o seu tipo? Digite:").classes("text-subtitle2")
            inp = ui.input(placeholder="ex.: .clip  ou  clip, rar, dwg (vários, separados por vírgula)").props("dense outlined").classes("w-96")
            inp.on("keydown.enter", lambda _e=None: (add_text(inp.value), inp.set_value("")))
            ui.button("Adicionar", on_click=lambda: (add_text(inp.value), inp.set_value(""))).props("outline dense")
        for g, ex in FCAT:
            with ui.row().classes("w-full items-start no-wrap").style("padding:8px 0;border-top:1px solid #ffffff14"):
                with ui.column().classes("gap-0").style("width:220px;flex:none"):
                    ui.label(g)
                    with ui.row().classes("gap-3"):
                        ui.label("marcar todos").classes("text-caption cursor-pointer").style("color:#4fc3f7").on(
                            "click", lambda ex=ex: put(list(cur()) + [e for e in ex if e not in cur()]))
                        ui.label("limpar").classes("text-caption cursor-pointer").style("color:#4fc3f7").on(
                            "click", lambda ex=ex: put([e for e in cur() if e not in ex]))
                with ui.row().classes("gap-1"):
                    for e in ex:
                        tog[e] = ui.button(e, on_click=lambda e=e: toggle(e)).props("dense no-caps size=sm rounded outline")
        ui.button("Limpar todos os filtros", icon="restart_alt", on_click=lambda: (flt_set({}), flt_touch(), paint())).props("outline").style("margin-top:14px")
    paint()


def tab_folder():
    d = G.data
    if d.get("has"):
        with ui.card().classes("w-full fbanner"):
            with ui.row().classes("items-center no-wrap gap-2"):
                ui.icon("warning_amber", size="sm").style("color:#fde68a")
                ui.label("Esta pasta contém arquivos que você marcou: " + ", ".join("%s (%d)" % (i["ext"], i["n"]) for i in d["has"]) + ". Cuidado ao manusear.").style("color:#fde68a")
    if d.get("hidden_n"):
        with ui.row().classes("items-center gap-1"):
            ui.icon("visibility_off", size="xs").classes("text-grey")
            ui.label("%d item(ns) escondido(s) pelos seus filtros (aba Filtros)." % d["hidden_n"]).classes("text-caption text-grey")
    w = d.get("win")
    if w:
        with ui.card().classes("w-full win-banner"):
            ui.icon("shield", size="sm").style("color:#fecaca")
            ui.label("Você está %s: %s" % ("numa área do WINDOWS" if w["n"] == "windows" else "numa pasta de PROGRAMAS INSTALADOS" if w["n"] == "programa"
                                              else "numa pasta de DADOS DE PROGRAMAS", w["t"])).classes("text-bold").style("color:#fecaca")
            ui.label(w["d"]).style("color:#fecaca")
            ui.label("Isto é do Windows: cuidado ao manusear. Confira bem o que for fazer, depois, direto no Windows.").classes("text-bold").style("color:#fecaca")

    @ui.refreshable
    def chart_area():
        maxn = {"vbar": 10, "tm": 40, "hbar": 15}.get(G.chart, 12)
        its, tot = make_items(d["children"], maxn)

        def click(it):
            if it.get("isdir"):
                navigate(it["path"])
            elif it.get("path"):
                do_reveal(it["path"])

        draw_chart(its, tot, G.chart, click)

    def set_chart(e):
        G.chart = e.value
        save_prefs()
        chart_area.refresh()

    with ui.card().classes("w-full"):
        with ui.row().classes("w-full items-center"):
            chart_picker(lambda k: (setattr(G, "chart", k), save_prefs(), chart_picker.refresh(), chart_area.refresh()))
            ui.space()
            ui.label("Clique num item do gráfico para entrar na pasta / mostrar o arquivo").classes("text-caption text-grey")
        chart_area()

    ch = d["children"][:1000]
    mx = max([c["size"] for c in ch] + [1])
    rows = []
    for i, c in enumerate(ch):
        rows.append({"path": c["path"], "name": c["name"], "isdir": c["isdir"], "size": c["size"], "size_txt": fmt(c["size"]),
                     "pct": round(c["size"] / d["size"] * 100, 2) if d["size"] else 0,
                     "pct_txt": pct_txt(c["size"] / d["size"] * 100) if d["size"] else "0%",
                     "files": c["nfiles"], "files_txt": "{:,}".format(c["nfiles"]).replace(",", "."),
                     "mtime": c["mtime"], "mtime_txt": fdate(c["mtime"]),
                     "bar": max(c["size"] / mx * 100, 0.5), "color": color_at(min(i, 40), 41), **wfields(c.get("win")), **ffields(c)})
    with ui.card().classes("w-full"):
        with ui.row().classes("w-full items-center"):
            ui.label("Conteúdo de " + d["name"]).classes("text-subtitle1")
            if d["total_children"] > len(ch):
                ui.label("(mostrando os %d maiores de %d)" % (len(ch), d["total_children"])).classes("text-caption text-grey")
            ui.space()
            flt = ui.input(placeholder="Filtrar por nome…").props("dense outlined clearable").classes("w-64")
            ui.button("Selecionar tudo", icon="select_all", on_click=lambda: select_all("folder")).props("outline")
        cols = [col("name", "Nome"), col("size", "Tamanho", "right"), col("pct", "% da pasta", "right"),
                col("files", "Arquivos", "right"), col("mtime", "Modificado", "right"), col("act", "", "right", False, "path")]
        t = make_table("folder", rows, cols, NAME_DIR_SLOT, default_sort="size")
        flt.bind_value_to(t, "filter")


def tab_files():
    f = G.files
    if f["min"] is None:  # padrao que se ajusta ao tamanho da pasta
        sz = G.data["size"]
        f["min"] = 100.0 if sz > 5 * 2**30 else 10.0 if sz > 500 * 2**20 else 1.0 if sz > 50 * 2**20 else 0.0
    with ui.card().classes("w-full"):
        with ui.row().classes("w-full items-end gap-3"):
            ui.number("Tamanho mínimo (MB)", min=0).bind_value(f, "min").props("dense outlined").classes("w-44")
            ui.input("Nome contém").bind_value(f, "q").props("dense outlined").classes("w-44")
            ui.input("Extensões (mp4,zip)").bind_value(f, "ext").props("dense outlined").classes("w-44")
            ui.number("Mais antigos que (dias)", min=0).bind_value(f, "older").props("dense outlined").classes("w-48")
            ui.select({c: (c or "Todos") for c in CATS_LIST}, label="Tipo").bind_value(f, "cat").props("dense outlined").classes("w-56")
            ui.button("Filtrar", icon="filter_alt", on_click=lambda: (f.__setitem__("res", None), tab_content.refresh()))

    def compute():
        if f["res"] is None:
            f["res"] = api_files({"path": [G.cur], "min_mb": [str(f["min"] or 0)], "q": [f["q"] or ""], "ext": [f["ext"] or ""],
                                  "older": [str(f["older"] or 0)], "cat": [f["cat"] or ""], "limit": ["300"]})
        return f["res"]

    def render(r):
        rows = [{"path": x["path"], "name": x["name"], "folder": x["folder"], "size": x["size"], "size_txt": fmt(x["size"]),
                 "mtime": x["mtime"], "mtime_txt": fdate(x["mtime"]), "isdir": False, **wfields(x.get("win")), **ffields(x)} for x in r["rows"]]
        with ui.card().classes("w-full"):
            with ui.row().classes("w-full items-center"):
                ui.label("%s arquivos" % "{:,}".format(r["count"]).replace(",", ".")).classes("text-subtitle1")
                ui.label("somando %s · mostrando os %d maiores" % (fmt(r["total_size"]), len(rows))).classes("text-caption text-grey")
                ui.space()
                ui.button("Selecionar tudo", icon="select_all", on_click=lambda: select_all("files")).props("outline")
            if rows:
                top = rows[:15]
                its = [{"label": x["name"], "size": x["size"], "path": x["path"], "isdir": False, "nfiles": 1, "win": x.get("win")} for x in r["rows"][:15]]
                its, tot = make_items(its, 15)
                kind = "hbar" if G.chart in ("tm", "hbar") else G.chart
                draw_chart(its, sum(i["size"] for i in its), kind, lambda it: do_reveal(it["path"]))
            cols = [col("name", "Arquivo"), col("size", "Tamanho", "right"), col("mtime", "Modificado", "right"), col("act", "", "right", False, "path")]
            make_table("files", rows, cols, NAME_FILE_SLOT, default_sort="size")

    lazy(compute, render)


def tab_types():
    def compute():
        if G.types is None:
            G.types = api_types(G.cur)
        return G.types

    def render(t):
        cats = [c for c in t["cats"] if c["size"] > 0]
        its = [{"label": c["cat"], "size": c["size"], "nfiles": c["count"], "isdir": None, "path": None} for c in cats]
        its, tot = make_items(its, 12)

        def open_cat(it):
            G.files["cat"] = it["label"]
            G.files["res"] = None
            G.tab = "files"
            main_view.refresh()

        with ui.card().classes("w-full"):
            chart_picker(lambda k: (setattr(G, "chart", k), save_prefs(), tab_content.refresh()))
            draw_chart(its, tot, G.chart, open_cat)
            ui.label("Clique num tipo para ver os arquivos dele").classes("text-caption text-grey")
        with ui.card().classes("w-full"):
            rows = [{"name": c["cat"], "size": c["size"], "size_txt": fmt(c["size"]), "count": c["count"],
                     "top": " · ".join("%s (%s)" % (e["ext"], fmt(e["size"])) for e in c["top"]), "path": c["cat"]} for c in t["cats"]]
            tb = ui.table(rows=rows, columns=[col("name", "Tipo"), col("size", "Tamanho", "right"), col("count", "Arquivos", "right"),
                                               col("top", "Extensões principais", "left", False), col("go", "", "right", False)],
                          row_key="name", pagination=20).classes("w-full dk-table").props("flat dense")
            tb.add_slot("body-cell-size", """<q-td :props="props" class="text-right"><b>{{ props.row.size_txt }}</b></q-td>""")
            tb.add_slot("body-cell-top", """<q-td :props="props" class="text-grey">{{ props.row.top }}</q-td>""")
            tb.add_slot("body-cell-go", """<q-td :props="props" class="text-right"><q-btn flat dense no-caps size="sm" label="Ver arquivos" icon-right="arrow_forward" @click="() => $parent.$emit('cat', props.row)"/></q-td>""")
            tb.on("cat", lambda e: open_cat({"label": e.args["name"]}))

    lazy(compute, render)


GROUP_COLS = [col("name", "Arquivo", sortable=False, field="path"), col("mtime", "Modificado", "right"), col("act", "", "right", False, "path")]


def group_block(key, title, icon, rows, keep_oldest):
    with ui.expansion(title, icon=icon).classes("w-full grp-exp"):
        with ui.row().classes("items-center gap-2 q-mb-sm"):
            ui.button("Selecionar grupo", icon="select_all", on_click=lambda: select_rows(key, rows)).props("outline dense no-caps")
            if keep_oldest:
                ui.button("Marcar extras (menos a mais antiga)", icon="done_all", on_click=lambda: select_rows(key, rows[1:])).props("outline dense no-caps")
        make_table(key, rows, GROUP_COLS, NAME_PATH_SLOT, pagination=0)


def file_rows(files, size=None):
    out = []
    for x in files:
        sz = size if size is not None else x.get("size", 0)
        out.append({"path": x["path"], "name": os.path.basename(x["path"]), "size": sz, "size_txt": fmt(sz),
                    "mtime": x["mtime"], "mtime_txt": fdate(x["mtime"]), "isdir": False, **wfields(x.get("win")), **ffields(x)})
    return out


@ui.refreshable
def dup_progress():
    if not DUP["running"]:
        return
    with ui.column().classes("w-full gap-1"):
        ui.label("%s…  %d%%" % (DUP["phase"], min(100, round(DUP["done"] / max(DUP["total"], 1) * 100))))
        ui.linear_progress(value=min(1, DUP["done"] / max(DUP["total"], 1)), show_value=False).props("rounded size=8px")


@ui.refreshable
def dup_results():
    r = G.dups
    if r is None:
        return
    if not r["groups"]:
        with ui.card().classes("w-full"):
            with ui.row().classes("items-center gap-2"):
                ui.icon("check_circle", size="sm").style("color:#86efac")
                ui.label("Nenhum duplicado encontrado.")
        return
    with ui.card().classes("w-full"):
        ui.label("%d grupo(s) · espaço desperdiçado: %s" % (r["total_groups"], fmt(r["wasted"]))).classes("text-subtitle1")
        ui.label("Em cada grupo, “Marcar extras” seleciona todas as cópias menos a mais antiga (que você provavelmente quer manter).").classes("text-caption text-grey")
    for gi, g in enumerate(r["groups"][:G.dup_shown]):
        rows = file_rows(g["files"], g["size"])
        group_block("d%d" % gi, "%d cópias · %s cada · desperdício %s" % (g["count"], fmt(g["size"]), fmt(g["wasted"])), "content_copy", rows, True)
    if len(r["groups"]) > G.dup_shown:
        ui.button("Mostrar mais grupos (%d restantes)" % (len(r["groups"]) - G.dup_shown), icon="expand_more",
                  on_click=lambda: (setattr(G, "dup_shown", G.dup_shown + 40), dup_results.refresh())).props("outline")


def start_dup_search(mn):
    G.dup_min = float(mn or 0)
    try:
        start_dups(G.cur, G.dup_min)
    except ApiError as e:
        ui.notify(str(e), type="negative")
        return
    G.dups = None
    G.dup_shown = 40
    G.dup_was = True
    G.sel.clear()
    sel_bar.refresh()
    dup_results.refresh()
    dup_progress.refresh()


def tab_dups():
    with ui.card().classes("w-full"):
        ui.label("Arquivos idênticos (mesmo conteúdo)").classes("text-subtitle1")
        ui.label("Compara tamanho, depois o começo e por fim o conteúdo completo. Em pastas de rede pode demorar.").classes("text-caption text-grey")
        with ui.row().classes("items-center gap-3"):
            mn = ui.number("Ignorar menores que (MB)", value=G.dup_min, min=0, step=0.5).props("dense outlined").classes("w-52")
            ui.button("Procurar duplicados nesta pasta", icon="content_copy", on_click=lambda: start_dup_search(mn.value))
        dup_progress()
    dup_results()


def tab_sim():
    with ui.card().classes("w-full"):
        ui.label("Arquivos com nome parecido").classes("text-subtitle1")
        ui.label("Ignora números, “cópia”, “final”, “(1)”, “v2”… Ex.: relatorio.docx, relatorio (1).docx e relatorio_final_v2.docx caem no mesmo grupo. Também agrupa séries como IMG_0001, IMG_0002. Atenção: nomes parecidos NÃO são necessariamente iguais.").classes("text-caption text-grey")
        with ui.row().classes("items-center gap-3"):
            mn = ui.number("Grupos com total ≥ (MB)", value=G.sim_min, min=0).props("dense outlined").classes("w-52")
            ui.button("Buscar", icon="search", on_click=lambda: (setattr(G, "sim_min", float(mn.value or 0)), setattr(G, "sim", None), tab_content.refresh()))

    def compute():
        if G.sim is None:
            G.sim = api_similar({"path": [G.cur], "min_mb": [str(G.sim_min)]})
        return G.sim

    def render(r):
        if not r["groups"]:
            with ui.card().classes("w-full"):
                ui.label("Nenhum grupo encontrado com esse filtro.")
            return
        with ui.card().classes("w-full"):
            ui.label("%d grupo(s) (mostrando os %d maiores)" % (r["total_groups"], len(r["groups"]))).classes("text-subtitle1")
        for gi, g in enumerate(r["groups"][:60]):
            rows = file_rows(g["files"])
            group_block("s%d" % gi, "“%s” · %d arquivos · %s no total" % (g["key"], g["count"], fmt(g["total"])), "text_fields", rows, False)

    lazy(compute, render)


# ------------------------------------------------------------------ estrutura principal
@ui.refreshable
def tab_content():
    G.tables.clear()
    {"folder": tab_folder, "files": tab_files, "types": tab_types, "dups": tab_dups, "sim": tab_sim, "flt": tab_flt}[G.tab]()


async def switch_tab(e):
    if e.value == G.tab:
        return
    await flt_flush()
    G.tab = e.value
    G.sel.clear()
    sel_bar.refresh()
    tab_content.refresh()


@ui.refreshable
def main_view():
    d = G.data
    if d is None:
        with ui.card().classes("w-full"):
            with ui.row().classes("items-center no-wrap gap-4"):
                ui.html(LOGO_SVG_BIG, sanitize=False)
                with ui.column().classes("gap-0"):
                    ui.label("Antares Archeo").classes("brand-name")
                    ui.label("Gerenciador de arquivos").classes("text-grey text-subtitle1")
            ui.label("Escolha uma pasta ou unidade no topo (botão Procurar…) e clique em Analisar. "
                     "Pode ser o disco C: inteiro, uma pasta qualquer ou uma unidade de rede (ex.: Z:\\).").classes("text-grey")
        return
    disk = status()["disk"]
    with ui.card().classes("w-full"):
        with ui.row().classes("w-full items-center no-wrap gap-2"):
            up = ui.button(icon="arrow_upward", on_click=go_up).props("flat round")
            up.tooltip("Subir um nível")
            up.set_enabled(len(d["crumbs"]) > 1)
            with ui.row().classes("items-center gap-0 grow"):
                for i, c in enumerate(d["crumbs"]):
                    if i:
                        ui.icon("chevron_right").classes("text-grey")
                    ui.button(c["name"], on_click=lambda p=c["path"]: navigate(p)).props("flat dense no-caps")
            ui.label("%s · %s arquivos" % (fmt(d["size"]), "{:,}".format(d["nfiles"]).replace(",", "."))).classes("text-subtitle1")
        if disk:
            pu = disk["used"] / disk["total"] * 100
            ui.label("Unidade: %s usados de %s (%d%%) · livre %s · esta pasta ocupa %s da unidade" % (
                fmt(disk["used"]), fmt(disk["total"]), round(pu), fmt(disk["free"]), pct_txt(d["size"] / disk["total"] * 100))).classes("text-caption text-grey")
            with ui.element("div").classes("w-full").style("height:10px;background:#050505;border-radius:6px;overflow:hidden"):
                ui.element("div").style("width:%.1f%%;height:100%%;background:%s" % (pu, grad_css()))
    with ui.tabs(value=G.tab, on_change=switch_tab).classes("w-full").props("align=left no-caps inline-label"):
        ui.tab("folder", label="Pasta atual", icon="folder")
        ui.tab("files", label="Maiores arquivos", icon="description")
        ui.tab("types", label="Por tipo", icon="palette")
        ui.tab("dups", label="Duplicados", icon="content_copy")
        ui.tab("sim", label="Nomes parecidos", icon="text_fields")
        ui.tab("flt", label="Filtros", icon="shield")
    tab_content()


@ui.refreshable
def progress_panel(st=None):
    if not st:
        return
    with ui.card().classes("w-full"):
        kind = {"hdd": "HDD detectado", "ssd": "SSD", "rede": "unidade de rede"}.get(st.get("kind"), "")
        modo = "%d %s%s%s" % (st.get("threads", 1), "leituras em paralelo" if st.get("threads", 1) > 1 else "leitura por vez",
                              (" (%s)" % kind) if kind else "", " · modo leve" if st.get("light") else "")
        ui.label("Analisando…  %s arquivos · %s pastas · %s · %ds · %s%s" % (
            "{:,}".format(st["files"]).replace(",", "."), "{:,}".format(st["dirs"]).replace(",", "."), fmt(st["bytes"]),
            round(st["elapsed"]), modo, (" · %d itens sem acesso" % st["errors"]) if st["errors"] else "")).classes("text-subtitle2")
        ui.linear_progress(show_value=False).props("indeterminate rounded size=6px")
        ui.label(st["current"][:170]).classes("path")


@ui.refreshable
def sel_bar():
    paths = sel_paths()
    if not paths:
        return
    with ui.row().classes("sel-bar items-center gap-2 no-wrap"):
        ui.label("%d selecionado(s) · %s" % (len(paths), fmt(sum(paths.values())))).classes("text-subtitle1")
        nw = sum(1 for q in paths if win_info(q, True))
        if nw:
            with ui.row().classes("items-center gap-1"):
                ui.icon("warning_amber", size="xs").style("color:#fca5a5")
                ui.label("%d item(ns) de programas ou dados do sistema: cuidado ao manusear" % nw).style("color:#fca5a5;font-size:13px")
        ui.space()
        ui.button("Mostrar selecionados no Explorer", icon="folder_open", on_click=open_selected)
        ui.button("Copiar caminhos", icon="content_copy", on_click=copy_paths).props("outline")
        ui.button("Limpar seleção", icon="deselect", on_click=clear_selection).props("outline")


LOGO_SVG_HDR = '''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="30" height="30"><defs><linearGradient id="agh" x1="8" y1="6" x2="56" y2="60" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#fb923c"/><stop offset="1" stop-color="#ef4444"/></linearGradient></defs><path d="M32.00 6.00 L33.76 20.75 L40.49 16.51 L36.25 23.24 L51.00 25.00 L36.25 26.76 L40.49 33.49 L33.76 29.25 L32.00 44.00 L30.24 29.25 L23.51 33.49 L27.75 26.76 L13.00 25.00 L27.75 23.24 L23.51 16.51 L30.24 20.75 Z" fill="url(#agh)" stroke="url(#agh)" stroke-width="0.8" stroke-linejoin="round"/><path d="M11 38 V52 a6 6 0 0 0 6 6 H47 a6 6 0 0 0 6 -6 V38" fill="none" stroke="url(#agh)" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/><path d="M24 50 H40" stroke="url(#agh)" stroke-width="3.6" stroke-linecap="round"/></svg>'''
LOGO_SVG_BIG = '''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64"><defs><linearGradient id="agb" x1="8" y1="6" x2="56" y2="60" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#fb923c"/><stop offset="1" stop-color="#ef4444"/></linearGradient></defs><path d="M32.00 6.00 L33.76 20.75 L40.49 16.51 L36.25 23.24 L51.00 25.00 L36.25 26.76 L40.49 33.49 L33.76 29.25 L32.00 44.00 L30.24 29.25 L23.51 33.49 L27.75 26.76 L13.00 25.00 L27.75 23.24 L23.51 16.51 L30.24 20.75 Z" fill="url(#agb)" stroke="url(#agb)" stroke-width="0.8" stroke-linejoin="round"/><path d="M11 38 V52 a6 6 0 0 0 6 6 H47 a6 6 0 0 0 6 -6 V38" fill="none" stroke="url(#agb)" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/><path d="M24 50 H40" stroke="url(#agb)" stroke-width="3.6" stroke-linecap="round"/></svg>'''
FAVICON = "data:image/svg+xml," + '%3Csvg%20xmlns%3D%22http%3A//www.w3.org/2000/svg%22%20viewBox%3D%220%200%2064%2064%22%20width%3D%2264%22%20height%3D%2264%22%3E%3Cdefs%3E%3ClinearGradient%20id%3D%22agf%22%20x1%3D%228%22%20y1%3D%226%22%20x2%3D%2256%22%20y2%3D%2260%22%20gradientUnits%3D%22userSpaceOnUse%22%3E%3Cstop%20offset%3D%220%22%20stop-color%3D%22%23fb923c%22/%3E%3Cstop%20offset%3D%221%22%20stop-color%3D%22%23ef4444%22/%3E%3C/linearGradient%3E%3C/defs%3E%3Cpath%20d%3D%22M32.00%206.00%20L33.76%2020.75%20L40.49%2016.51%20L36.25%2023.24%20L51.00%2025.00%20L36.25%2026.76%20L40.49%2033.49%20L33.76%2029.25%20L32.00%2044.00%20L30.24%2029.25%20L23.51%2033.49%20L27.75%2026.76%20L13.00%2025.00%20L27.75%2023.24%20L23.51%2016.51%20L30.24%2020.75%20Z%22%20fill%3D%22url%28%23agf%29%22%20stroke%3D%22url%28%23agf%29%22%20stroke-width%3D%220.8%22%20stroke-linejoin%3D%22round%22/%3E%3Cpath%20d%3D%22M11%2038%20V52%20a6%206%200%200%200%206%206%20H47%20a6%206%200%200%200%206%20-6%20V38%22%20fill%3D%22none%22%20stroke%3D%22url%28%23agf%29%22%20stroke-width%3D%224.2%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22/%3E%3Cpath%20d%3D%22M24%2050%20H40%22%20stroke%3D%22url%28%23agf%29%22%20stroke-width%3D%223.6%22%20stroke-linecap%3D%22round%22/%3E%3C/svg%3E'

# ----------------------------------------------------------------- relatorio visual da verificacao leve
SC = {"ok": "#22c55e", "warn": "#f59e0b", "bad": "#ef4444", "unk": "#8f98b3"}
SC_TXT = {"ok": "Saudável", "warn": "Atenção", "bad": "Problema", "unk": "Sem informação"}
REPORT_W = 760


def _t(x, y, text, size=14, color="#e8e8e8", bold=False, align="left"):
    return {"type": "text", "x": x, "y": y, "silent": True,
            "style": {"text": text, "fill": color, "font": "%s %dpx Segoe UI, sans-serif" % ("bold" if bold else "normal", size), "textAlign": align}}


def _gauge(cx, cy, val, vmax, color, fmt_, r=82):
    return {"type": "gauge", "center": [cx, cy], "radius": r, "startAngle": 210, "endAngle": -30, "min": 0, "max": vmax,
            "pointer": {"show": False}, "silent": True, "animation": False,
            "progress": {"show": val is not None, "width": 14, "roundCap": True, "itemStyle": {"color": color}},
            "axisLine": {"roundCap": True, "lineStyle": {"width": 14, "color": [[1, "#2a2a2a"]]}},
            "axisTick": {"show": False}, "splitLine": {"show": False}, "axisLabel": {"show": False}, "title": {"show": False},
            "detail": {"offsetCenter": [0, 0], "fontSize": 28, "fontWeight": "bold", "color": "#ffffff", "formatter": fmt_ if val is not None else "—"},
            "data": [{"value": val or 0}]}


def hq_report_height(c):
    n = max(1, len(c["discos"]))
    return 84 + n * 330 + (230 if c["volumes"] else 0) + 120


def hq_report_option(c):
    W = REPORT_W
    gr, se = [], []
    gr.append(_t(28, 22, "Antares Archeo · Verificação leve do disco", 20, "#ffffff", True))
    gr.append(_t(28, 52, "Gerenciador de arquivos · %s%s" % (c["quando"], "" if c["elevado"] else " · sem administrador: só o status geral foi lido"), 12, "#8f98b3"))
    y = 90
    for d in (c["discos"] or []):
        col = SC[d["status"]]
        gr.append(_t(28, y, d["nome"], 18, "#ffffff", True))
        gr.append(_t(28, y + 26, "%s · %.0f GB · saúde informada pelo Windows: %s" % (d["tipo"], d["tamanho"] / 1073741824.0, d["saude"]), 12, "#8f98b3"))
        gr.append({"type": "rect", "x": W - 168, "y": y - 2, "silent": True, "shape": {"width": 140, "height": 30, "r": 15},
                   "style": {"fill": col + "2a", "stroke": col, "lineWidth": 1.5}})
        gr.append(_t(W - 98, y + 5, SC_TXT[d["status"]], 14, col, True, "center"))
        life, temp = d["life"], d["temp"]
        lc = "#22c55e" if (life or 0) >= 50 else "#f59e0b" if (life or 0) >= 20 else "#ef4444"
        tc = "#22c55e" if (temp or 0) < 50 else "#f59e0b" if (temp or 0) < 60 else "#ef4444"
        cy = y + 150
        se.append(_gauge(130, cy, life, 100, lc, "{value}%"))
        se.append(_gauge(360, cy, temp, 80, tc, "{value} °C"))
        if life is not None:
            gr.append(_t(130, cy + 62, "Vida útil restante", 13, "#c8cde0", False, "center"))
        else:  # vem do proprio disco; HDDs (e alguns SSDs) nao informam, entao nao inventamos um valor
            gr.append(_t(130, cy + 62, "Vida útil não informada", 13, "#c8cde0", False, "center"))
            gr.append(_t(130, cy + 80, "HDDs não informam" if d["tipo"] == "HDD" else "este disco não informa", 11, "#8f98b3", False, "center"))
        gr.append(_t(360, cy + 62, "Temperatura" if temp is not None else "Temperatura não informada", 13, "#c8cde0", False, "center"))
        horas = d["horas"]
        lin = [("Horas ligado", ("%s h (~%d dias)" % (format(int(horas), ",").replace(",", "."), round(horas / 24))) if horas is not None else "—"),
               ("Erros de leitura", str(int(d["errosLeitura"])) if d["errosLeitura"] is not None else "—"),
               ("Erros de escrita", str(int(d["errosEscrita"])) if d["errosEscrita"] is not None else "—"),
               ("Não corrigidos", str(int(d["naoCorrigidos"])) if d["naoCorrigidos"] is not None else "—")]
        for k, (a, b) in enumerate(lin):
            gr.append(_t(500, y + 84 + k * 34, a, 12, "#8f98b3"))
            gr.append(_t(500, y + 100 + k * 34, b, 15, "#ffffff", True))
        y += 330
    if c["volumes"]:
        gr.append(_t(28, y - 6, "Espaço nos volumes", 16, "#ffffff", True))
        for k, v in enumerate(c["volumes"][:4]):
            cx, cy = 100 + k * 175, y + 100
            colv = "#ef4444" if v["pct"] >= 95 else "#f59e0b" if v["pct"] >= 90 else "#38bdf8"
            se.append({"type": "pie", "center": [cx, cy], "radius": [44, 64], "silent": True, "animation": False, "label": {"show": False},
                       "itemStyle": {"borderColor": "#141414", "borderWidth": 2},
                       "data": [{"value": max(v["usado"], 1), "itemStyle": {"color": colv}}, {"value": max(v["tamanho"] - v["usado"], 1), "itemStyle": {"color": "#2a2a2a"}}]})
            gr.append(_t(cx, cy - 14, "%d%%" % v["pct"], 22, "#ffffff", True, "center"))
            gr.append(_t(cx, cy + 10, "usado", 11, "#8f98b3", False, "center"))
            gr.append(_t(cx, cy + 76, "%s (%s)" % (v["letra"], v["sistema"]), 13, "#c8cde0", True, "center"))
            gr.append(_t(cx, cy + 94, "%.0f de %.0f GB%s" % (v["usado"] / 1073741824.0, v["tamanho"] / 1073741824.0, " · sujo" if v["sujo"] else ""), 11, "#8f98b3", False, "center"))
        y += 230
    vc = SC[{"ok": "ok", "warn": "warn", "bad": "bad"}[c["nivel"]]]
    linhas = textwrap.wrap("RESULTADO: " + c["veredito"], 80)
    for k, ln in enumerate(linhas):
        gr.append(_t(28, y - 4 + k * 20, ln, 14, vc, True))
    for k, n in enumerate(c["notas"][:2]):
        gr.append(_t(28, y - 4 + len(linhas) * 20 + 6 + k * 18, "• " + n, 12, "#f59e0b"))
    return {"backgroundColor": "#141414", "animation": False, "graphic": gr, "series": se}


async def show_report(c):
    H = hq_report_height(c)
    state = {}
    with ui.dialog() as dlg, ui.card().classes("w-[840px] max-w-full"):
        with ui.scroll_area().style("height:min(66vh,%dpx);width:100%%" % H):
            state["chart"] = ui.echart(hq_report_option(c)).style("width:%dpx;height:%dpx" % (REPORT_W, H))

        async def save_image():
            data = await state["chart"].run_chart_method("getDataURL", {"type": "png", "pixelRatio": 2, "backgroundColor": "#141414"})
            raw = base64.b64decode(str(data).split(",", 1)[1])
            pasta = os.path.join(os.path.expanduser("~"), "Downloads")
            os.makedirs(pasta, exist_ok=True)
            caminho = os.path.join(pasta, time.strftime("AntaresArcheo_saude_%Y%m%d_%H%M%S.png"))
            with open(caminho, "wb") as f:
                f.write(raw)
            ui.notify("Imagem salva em Downloads: " + os.path.basename(caminho), type="positive")
            try:
                subprocess.Popen('explorer /select,"%s"' % caminho)
            except Exception:  # noqa
                pass

        async def fechar():
            if await confirm("Tem certeza que quer sair?",
                             "As informações deste relatório serão perdidas: ele não pode ser reaberto, só fazendo a verificação de novo.\n\n"
                             "Se quiser guardar, volte e use “Baixar imagem”.", "Sim, sair", "Voltar"):
                dlg.close()
                dlg.delete()

        with ui.row().classes("w-full items-center"):
            ui.button("Baixar imagem", icon="download", on_click=save_image).props("outline")
            ui.label("Salva em Downloads").classes("text-caption text-grey")
            ui.space()
            ui.button("Fechar", on_click=fechar).props("color=primary")
    dlg.props("persistent")
    dlg.on("shake", lambda e: fechar())  # clicar fora ou ESC tambem pergunta
    dlg.open()


OPTS = {
    "light": {"ic": "eco", "nome": "Modo leve", "toggle": True,
              "tip": "Modo leve: analisa com 1 leitura por vez e prioridade baixa. Demora mais, mas deixa o computador mais livre. "
                     "Bom para PCs fracos ou para usar o PC enquanto a análise roda. "
                     "Desligado (padrão): 4 leituras em paralelo (2 se o disco for HDD).",
              "confirm": "O Modo leve analisa com 1 leitura por vez e prioridade baixa. A análise demora mais, mas deixa o computador mais livre.\n\n"
                         "Vale a partir da próxima análise.",
              "ok": "Ativar"},
    "temp": {"ic": "thermostat", "nome": "Temperatura", "toggle": True,
             "tip": "Temperatura em tempo real: mostra aqui no topo a temperatura do disco, atualizada a cada poucos segundos. "
                    "O Windows pede permissão de administrador só para ler o sensor. Nada é alterado.",
             "confirm": "Vou mostrar a temperatura do disco em tempo real, aqui no topo.\n\n"
                        "O Windows vai pedir permissão de administrador, só para LER o sensor. Nada é alterado.",
             "ok": "Ativar"},
    "hq": {"ic": "monitor_heart", "nome": "Verificação leve do disco",
           "tip": "Verificação leve (rápida, 10 a 20 s): lê o relatório de saúde do disco: status geral, temperatura, desgaste, horas ligado, "
                  "erros e se o volume está marcado para verificação. Pede permissão de administrador para os detalhes; "
                  "se recusar, mostra só o status geral. Só leitura.",
           "confirm": "Vou ler o relatório de saúde do disco (status geral, temperatura, desgaste, horas ligado e erros). Leva uns 10 a 20 segundos.\n\n"
                      "O Windows vai pedir permissão de administrador para ler os detalhes. Se você recusar, mostro só o status geral. Nada é alterado.",
           "ok": "Verificar"},
    "hh": {"ic": "troubleshoot", "nome": "Verificação pesada do disco",
           "tip": "Verificação pesada (demorada): roda o chkdsk em modo de exame no disco que você está analisando: procura erros no sistema de arquivos "
                  "e NÃO corrige nada. Pode levar de minutos a horas e usa bastante o disco. Cuidado: se o disco já estiver com defeito (barulhos, travamentos, erros), evite repetir esta verificação várias vezes; ler o disco inteiro de uma vez exige bastante dele e, num HDD com problema, pode piorar a falha. Faça backup antes. Em disco saudável não há problema. Se o chkdsk não puder examinar o disco neste PC, "
                  "faz um teste de leitura de todos os arquivos (só leitura). Dá para cancelar.",
           "confirm": "Vou rodar o chkdsk em modo de exame no disco @DRV@. Ele só PROCURA erros no sistema de arquivos e NÃO corrige nada.\n\n"
                      "Pode levar de alguns minutos a horas e usa bastante o disco. Cuidado: se o disco já estiver com defeito (barulhos, travamentos, erros), evite repetir esta verificação várias vezes; ler o disco inteiro de uma vez exige bastante dele e, num HDD com problema, pode piorar a falha. Faça backup antes. Em disco saudável não há problema. O Windows vai pedir permissão de administrador. "
                      "Se o chkdsk não puder examinar este disco, faço um teste de leitura de todos os arquivos no lugar (só leitura). "
                      "Você pode cancelar quando quiser.",
           "ok": "Iniciar"},
}


CSS = """
body, .q-page, .nicegui-content, .q-layout {background:#0a0a0a !important}
.q-header {background:#0f0f0f !important; border-bottom:1px solid #2c2c2c; box-shadow:none}
.q-card {background:#141414 !important; border:1px solid #2c2c2c; box-shadow:none !important; border-radius:12px}
.q-table, .q-table__card, .q-table thead tr th {background:transparent !important}
.q-table thead th {color:#8f98b3; font-weight:500}
.q-table tbody td {border-color:#232323}
.q-table tbody tr:hover td {background:#1b1b1b}
.q-tabs {border-bottom:1px solid #2c2c2c}
.bg-primary, .q-btn.bg-primary {color:#04121f !important}
.q-expansion-item {border:1px solid #2c2c2c; border-radius:10px; margin-bottom:10px; background:#101010}
.q-expansion-item__container > .q-item {background:#1a1a1a; border-radius:10px 10px 0 0}
* {-webkit-tap-highlight-color: transparent}
*:focus, *:focus-visible {outline:none !important}
.q-focus-helper {display:none !important}
body {user-select:none; -webkit-user-select:none}
.path, input, textarea {user-select:text; -webkit-user-select:text}
canvas {outline:none; user-select:none}
.nm {cursor:default}
.nm.dir {color:#7dd3fc; cursor:pointer}
.nm.dir:hover {text-decoration:underline}
.minibar {height:4px; border-radius:3px; margin-top:3px; min-width:2px}
.path {color:#8f98b3; font-size:12px; word-break:break-all}
.swatch {width:12px; height:12px; border-radius:3px; flex:none}
.brand-name {font-size:30px; font-weight:700; letter-spacing:.5px; line-height:1.1; background:linear-gradient(90deg,#fb923c,#ef4444); -webkit-background-clip:text; background-clip:text; color:transparent}
.grad-swatch {width:52px; height:10px; border-radius:5px; flex:none}
.logo-box {line-height:0}
.q-header {z-index: 2000 !important}
.nicegui-echart [style*="z-index: 9999999"], .nicegui-echart [style*="z-index:9999999"] {pointer-events: none !important}
.q-tooltip {pointer-events: none !important}
.q-menu {z-index: 6000 !important; max-width: 96vw !important}
.q-menu .q-item {min-height: 46px}
@media (max-width: 760px) {
  .q-header input {min-width: 100% !important}
  .q-header .q-btn {min-height: 40px}
  .opts-menu .q-item {min-height: 54px; font-size: 15px}
}
.wb {display:inline-flex; align-items:center; gap:3px; font-size:10px; font-weight:700; letter-spacing:.4px; padding:1px 8px; border-radius:10px; margin-left:8px; white-space:nowrap; border:1px solid; vertical-align:middle}
.wb.windows {color:#fecaca; background:#7f1d1d66; border-color:#ef4444}
.wb.programa, .wb.dados {color:#fde68a; background:#78350f66; border-color:#f59e0b}
.wb.hasb {color:#fde68a; background:#78350f66; border-color:#f59e0b}
.fbanner {border:1px solid #f59e0b !important; background:#78350f55 !important}
.win-banner {border:1px solid #ef4444 !important; background:#450a0a88 !important}
.legend-row {padding:4px 8px; border-radius:6px; cursor:pointer}
.legend-row:hover {background:#1f1f1f}
.ellipsis {overflow:hidden; text-overflow:ellipsis; white-space:nowrap}
.sel-bar {position:fixed; left:0; right:0; bottom:0; z-index:2000; padding:12px 24px; background:rgba(0,0,0,.92);
          border-top:1px solid #38bdf8}
"""


@ui.page("/")
def index():
    ui.dark_mode(True)
    ui.colors(primary="#38bdf8")
    ui.add_css(CSS)
    ui.add_head_html('<link rel="icon" type="image/svg+xml" href="%s">' % FAVICON)
    ui.button.default_props("no-ripple no-caps")
    ui.tab.default_props("no-ripple")

    if ST.root is not None and G.data is None:
        try:
            G.data = api_tree(ST.root_path)
            G.cur = ST.root_path
        except ApiError:
            pass

    def scan_clicked():
        p = (path_in.value or "").strip()
        if not p:
            ui.notify("Digite ou escolha uma pasta.", type="warning")
            return
        try:
            start_scan(p, G.light)
        except ApiError as e:
            ui.notify(str(e), type="negative")
            return
        reset_caches()
        G.was_scanning = True
        cancel_btn.set_visibility(True)
        sel_bar.refresh()
        progress_panel.refresh(status())

    def pick_clicked():
        open_picker("Escolher pasta para analisar", path_in.value, lambda p: (path_in.set_value(p), scan_clicked()))

    def rescan():
        if ST.root_path:
            path_in.set_value(ST.root_path)
            scan_clicked()

    def cancel_clicked():
        ST.cancel = True

    def set_pal(name):
        if G.pal == name:
            return
        G.pal = name
        save_prefs()
        main_view.refresh()

    def open_custom():
        with ui.dialog() as dlg, ui.card().classes("w-[460px] max-w-full"):
            ui.label("Cores personalizadas").classes("text-h6")
            ui.label("Escolha duas cores: o item mais pesado fica com a primeira, o mais leve com a segunda, "
                     "e os demais recebem tons intermediários.").classes("text-grey")
            with ui.row().classes("gap-4 no-wrap"):
                c1 = ui.color_input("Mais pesado", value=G.c1).props("dense outlined dark")
                c2 = ui.color_input("Mais leve", value=G.c2).props("dense outlined dark")
            prev = ui.element("div")

            def upd():
                prev.style(replace="width:100%%;height:16px;border-radius:8px;background:linear-gradient(90deg,%s,%s)" % (c1.value or G.c1, c2.value or G.c2))

            c1.on_value_change(lambda e: upd())
            c2.on_value_change(lambda e: upd())
            upd()

            def apply():
                G.c1, G.c2, G.pal = (c1.value or G.c1), (c2.value or G.c2), "Personalizado"
                save_prefs()
                dlg.close()
                main_view.refresh()

            with ui.row().classes("w-full justify-end"):
                ui.button("Cancelar", on_click=dlg.close).props("flat")
                ui.button("Aplicar", on_click=apply).props("color=primary")
        dlg.on("hide", lambda e: ui.timer(0.5, dlg.delete, once=True))
        dlg.open()

    cm_badges = {}
    cm_custom = {}

    def build_colors():
        if not cm_badges:
            with cmenu:
                for name in PALS:
                    if name == "Personalizado":
                        continue
                    with ui.menu_item(on_click=lambda n=name: set_pal(n)):
                        with ui.row().classes("items-center no-wrap gap-3 w-full"):
                            ui.element("div").classes("grad-swatch").style("background:linear-gradient(90deg,%s)" % ",".join(PALS[name]))
                            ui.label(name).classes("grow")
                            cm_badges[name] = ui.badge("em uso")
                ui.separator()
                with ui.menu_item(on_click=open_custom):
                    with ui.row().classes("items-center no-wrap gap-3 w-full"):
                        cm_custom["sw"] = ui.element("div").classes("grad-swatch")
                        ui.label("Personalizado…").classes("grow")
                        cm_badges["Personalizado"] = ui.badge("em uso")
        for nome, bd in cm_badges.items():
            bd.set_visibility(G.pal == nome)
        cm_custom["sw"].style(replace="background:linear-gradient(90deg,%s,%s)" % (G.c1, G.c2))

    def heavy_drive():
        r = ST.root_path or "C:"
        return r[:2].upper() if re.match(r"^[A-Za-z]:", r) else "C:"

    def update_temp():
        if not G.temp_on:
            temp_box.set_visibility(False)
            return
        s = temp_status()
        temp_box.set_visibility(True)
        if s["state"] in ("denied", "error"):
            G.temp_on = False
            temp_box.set_visibility(False)
            ui.notify(s.get("note") or "Não foi possível ler a temperatura.", type="negative")
            return
        if s["disk"] is None or s["age"] is None:
            temp_chip.set_text("aguardando permissão e a primeira leitura…")
            temp_chip.style(replace="color:#8f98b3;font-size:13px")
            return
        v = s["disk"]
        temp_chip.set_text("Disco %s °C%s" % (("%g" % v), " (sem atualização)" if s["age"] > 20 else ""))
        temp_chip.style(replace="color:%s;font-size:13px" % ("#f87171" if v >= 60 else "#fbbf24" if v >= 50 else "#86efac"))

    async def run_quick():
        hq_start()
        with ui.dialog() as dlg, ui.card().classes("w-[440px] max-w-full"):
            ui.label("Verificação leve do disco").classes("text-h6")
            ui.label("Lendo o relatório de saúde… (o Windows pode pedir permissão de administrador)").classes("text-grey")
            ui.linear_progress(show_value=False).props("indeterminate rounded")
        dlg.props("persistent")
        dlg.open()
        for _ in range(120):
            await asyncio.sleep(1.5)
            if HQ["state"] in ("done", "error"):
                break
        dlg.close()
        dlg.delete()
        if HQ.get("cards"):
            await show_report(HQ["cards"])
        else:
            await info_dialog("Verificação leve do disco", HQ["text"] or "Sem resultado.")

    async def cancel_heavy():
        if await confirm("Cancelar a verificação?", "Ela será interrompida. Nada foi alterado no disco.", "Cancelar verificação"):
            hh_cancel()

    def show_heavy():
        G.hh_open = True
        with ui.dialog() as dlg, ui.card().classes("w-[680px] max-w-full"):
            ui.label("Verificação pesada do disco").classes("text-h6")
            st_lbl = ui.label("Aguardando a permissão do Windows…").classes("text-grey")
            bar = ui.linear_progress(value=0.03, show_value=False).props("rounded size=8px")
            out = ui.label("").classes("whitespace-pre-wrap").style("font-family:Consolas,monospace;font-size:12px;max-height:240px;overflow:auto")
            with ui.row().classes("w-full justify-end"):
                hide_b = ui.button("Esconder (continua em segundo plano)", on_click=dlg.close).props("flat")
                cancel_b = ui.button("Cancelar verificação", on_click=cancel_heavy).props("color=negative")
                close_b = ui.button("Fechar", on_click=dlg.close).props("color=primary")
                close_b.set_visibility(False)

            def refresh():
                s = HH["state"]
                fim = s in ("done", "cancelled", "denied", "error")
                if s == "asking":
                    st_lbl.set_text("Aguardando a permissão do Windows…")
                elif s == "running":
                    st_lbl.set_text("%s %s · %d%% · %d min" % ("Teste de leitura de" if HH.get("phase") == "leitura" else "Verificando", HH["drive"],
                                                              HH["progress"], round((time.time() - HH["started"]) / 60)))
                else:
                    st_lbl.set_text(HH["text"] or "")
                bar.set_value(max(0.03, HH["progress"] / 100.0))
                out.set_text(HH["tail"] or "")
                if fim:
                    cancel_b.set_visibility(False)
                    hide_b.set_visibility(False)
                    close_b.set_visibility(True)

            ui.timer(1.5, refresh)
            refresh()
        dlg.on("hide", lambda e: (setattr(G, "hh_open", False), ui.timer(0.5, dlg.delete, once=True)))
        dlg.open()

    async def opt_action(key):
        o = OPTS[key]
        if key == "light":
            if G.light:
                G.light = False
                save_prefs()
                ui.notify("Modo leve desligado.")
                return
            if not await confirm("Ativar o Modo leve?", o["confirm"], o["ok"]):
                return
            G.light = True
            save_prefs()
            ui.notify("Modo leve ligado: vale para a próxima análise.")
        elif key == "temp":
            if G.temp_on:
                temp_stop()
                G.temp_on = False
                update_temp()
                ui.notify("Temperatura desligada.")
                return
            if not await confirm("Mostrar a temperatura do disco?", o["confirm"], o["ok"]):
                return
            temp_start()
            G.temp_on = True
            update_temp()
        elif key == "hq":
            if await confirm("Fazer a verificação leve do disco?", o["confirm"], o["ok"]):
                await run_quick()
        elif key == "hh":
            d = heavy_drive()
            if await confirm("Fazer a verificação pesada do disco %s?" % d, o["confirm"].replace("@DRV@", d), o["ok"]):
                hh_start(d + "\\")
                show_heavy()

    om_badges = {}

    def build_opts():
        if not om_badges:
            with omenu:
                for key, o in OPTS.items():
                    with ui.menu_item(on_click=lambda k=key: opt_action(k)) as mi:
                        with ui.row().classes("items-center no-wrap gap-3 w-full"):
                            ui.icon(o["ic"])
                            ui.label(o["nome"]).classes("grow")
                            if o.get("toggle"):
                                om_badges[key] = ui.badge("")
                    with mi:
                        ui.tooltip(o["tip"]).style("max-width:340px;font-size:13px;line-height:1.4;white-space:normal;padding:10px 12px")
        for key, bd in om_badges.items():
            on = G.light if key == "light" else G.temp_on
            bd.set_text("ligado" if on else "desligado")
            bd._props["color"] = "primary" if on else "grey-9"
            bd._props["text-color"] = "dark" if on else "grey-5"
            bd.update()

    with ui.header().classes("items-center gap-2").style("padding:10px 20px;flex-wrap:wrap"):
        ui.html(LOGO_SVG_HDR, sanitize=False).classes("logo-box").tooltip("Antares Archeo — Gerenciador de arquivos")
        path_in = ui.input(placeholder="Digite o caminho (C:\\ , Z:\\ , \\\\servidor\\pasta) ou clique em Procurar…").classes("grow").style("min-width:300px").props("dense outlined dark")
        path_in.value = ST.root_path or ""
        path_in.on("keydown.enter", scan_clicked)
        ui.button("Procurar…", icon="folder_open", on_click=pick_clicked).props("outline")
        ui.button("Analisar", icon="search", on_click=scan_clicked).props("color=primary")
        cancel_btn = ui.button(icon="close", on_click=cancel_clicked).props("flat round color=negative")
        cancel_btn.tooltip("Cancelar a análise")
        cancel_btn.set_visibility(ST.scanning)
        ui.button(icon="refresh", on_click=rescan).props("flat round").tooltip("Reanalisar")
        with ui.button("Cores", icon="palette").props("flat no-caps"):
            cmenu = ui.menu()
            cmenu.on("before-show", lambda e: build_colors())
        with ui.row().classes("items-center gap-2 no-wrap").style("margin-left:auto"):
            heavy_chip = ui.button("", icon="troubleshoot", on_click=show_heavy).props("outline dense no-caps color=primary")
            heavy_chip.set_visibility(False)
            with ui.row().classes("items-center no-wrap gap-1") as temp_box:
                ui.icon("thermostat", size="xs").classes("text-grey")
                temp_chip = ui.label("").style("font-size:13px;white-space:nowrap")
            temp_box.set_visibility(False)
            with ui.button(icon="settings").props("flat round").tooltip("Opções"):
                omenu = ui.menu().props('anchor="bottom right" self="top right"').classes("opts-menu")
                omenu.on("before-show", lambda e: build_opts())

    with ui.column().classes("w-full gap-3").style("max-width:1500px;margin:0 auto;padding:16px 20px 110px"):
        progress_panel(status() if ST.scanning else None)
        main_view()
    sel_bar()

    def tick():
        st = status()
        cancel_btn.set_visibility(st["scanning"])
        if st["scanning"]:
            G.was_scanning = True
            progress_panel.refresh(st)
        elif G.was_scanning:
            G.was_scanning = False
            after_scan()
        if DUP["running"]:
            G.dup_was = True
            dup_progress.refresh()
        elif G.dup_was:
            G.dup_was = False
            G.dups = DUP["result"] if DUP.get("scope") == G.cur else None  # so vale para a pasta em que foi pedido
            dup_progress.refresh()
            dup_results.refresh()
            if DUP.get("error"):
                ui.notify("Erro nos duplicados: %s" % DUP["error"], type="negative")

    ui.timer(0.5, tick)
    ui.timer(3.0, update_temp)

    hh_prev = {"s": HH["state"]}

    async def hh_watch():
        st_ = HH["state"]
        ativo = st_ in ("asking", "running")
        heavy_chip.set_visibility(ativo)
        if ativo:
            heavy_chip.set_text("%s %s %d%%" % ("Teste de leitura" if HH.get("phase") == "leitura" else "Verificando", HH["drive"], HH["progress"]))
        if hh_prev["s"] in ("asking", "running") and st_ in ("done", "cancelled", "denied", "error") and not G.hh_open:
            await info_dialog("Verificação pesada do disco", HH["text"] or "Terminou.")
        hh_prev["s"] = st_

    ui.timer(1.0, hh_watch)


def _icon_path():
    """Caminho do antares_archeo.ico (ao lado do programa, ou dentro do .exe)."""
    for base in (getattr(sys, "_MEIPASS", None), os.path.dirname(os.path.abspath(__file__)), os.getcwd()):
        if base:
            p = os.path.join(base, "antares_archeo.ico")
            if os.path.isfile(p):
                return p
    return None


def _window_geometry():
    """(largura, altura, x, y) da janela: ~85% da area util da tela (sem a barra de tarefas), no maximo 1400x900, centralizada."""
    ax, ay, aw, ah = 0, 0, 1536, 864
    try:
        if IS_WIN:
            import ctypes
            from ctypes import wintypes
            r = wintypes.RECT()
            ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(r), 0)  # SPI_GETWORKAREA (tela principal)
            if r.right - r.left > 0 and r.bottom - r.top > 0:
                ax, ay, aw, ah = r.left, r.top, r.right - r.left, r.bottom - r.top
    except Exception:  # noqa
        pass
    w = max(720, min(1400, int(aw * 0.85)))
    h = max(520, min(900, int(ah * 0.85)))
    return w, h, ax + max(0, (aw - w) // 2), ay + max(0, (ah - h) // 2)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


if __name__ in {"__main__", "__mp_main__"}:
    multiprocessing.freeze_support()
    if "--port" in sys.argv:
        os.environ["ANALISADOR_PORT"] = sys.argv[sys.argv.index("--port") + 1]
    os.environ.setdefault("ANALISADOR_PORT", str(_free_port()))
    # Janela sem aceleracao de video (GPU): em PCs com driver de video antigo ou adaptador de video virtual o Chromium
    # pode "perder" cliques em partes da janela. Para voltar a usar a GPU: defina ANTARES_GPU=1 antes de abrir.
    if os.environ.get("ANTARES_GPU") != "1":
        os.environ.setdefault("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "--disable-gpu --disable-gpu-compositing --disable-features=CalculateNativeWinOcclusion")
    native = True  # este programa e a versao de JANELA (desktop); a versao de navegador e outro arquivo, sem NiceGUI
    try:
        import webview  # noqa: F401
    except Exception:  # noqa
        native = False  # sem pywebview: cai para o navegador so para nao falhar
    os.environ.setdefault("ANALISADOR_NATIVE", "1" if native else "0")
    native = os.environ["ANALISADOR_NATIVE"] == "1"
    G.native = native
    _w, _h, _x, _y = _window_geometry()
    if native:
        app.native.window_args.update({"x": _x, "y": _y})
        _ico = _icon_path()
        if _ico:
            app.native.start_args["icon"] = _ico  # icone do Archeo na janela (no lugar do icone do Python)
        try:  # a barra de tarefas passa a mostrar o icone do programa, nao o do Python
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("AntaresArcheo.Janela")
        except Exception:  # noqa
            pass
    ui.run(host="127.0.0.1", port=int(os.environ["ANALISADOR_PORT"]), title="Antares Archeo - Gerenciador de arquivos", dark=True, reload=False,
           native=native, show=(not native and "--no-open" not in sys.argv), window_size=(_w, _h),
           uvicorn_logging_level="warning", show_welcome_message=False, reconnect_timeout=30)
