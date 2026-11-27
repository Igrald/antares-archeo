#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Antares Archeo  -  Gerenciador de arquivos: mostra o que ocupa espaco, com graficos interativos.

Como usar:  python antares_archeo.py   (abre o navegador sozinho)
Somente biblioteca padrao do Python (3.9+). Nada vai para a internet:
o servidor escuta apenas em 127.0.0.1.

SOMENTE LEITURA: este programa nao apaga, nao move, nao renomeia e nao cria nada.
Ele so le o disco e abre o Explorer nos itens que voce escolher.
"""
import os, sys, re, json, time, heapq, hashlib, shutil, socket, threading, subprocess, secrets, webbrowser, stat
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.setrecursionlimit(6000)
IS_WIN = os.name == "nt"
TOKEN = secrets.token_hex(16)
PORT = 8765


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


# ----------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "AntaresArcheo"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self):
        return self.headers.get("Host", "") in ("127.0.0.1:%d" % PORT, "localhost:%d" % PORT)

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "host invalido"})
        u = urlparse(self.path)
        q = parse_qs(u.query)
        g = lambda k, d="": q.get(k, [d])[0]
        try:
            if u.path == "/":
                return self._send(200, HTML.replace("__TOKEN__", TOKEN).encode("utf-8"), "text/html; charset=utf-8")
            if u.path == "/api/status":
                return self._send(200, {"scanning": ST.scanning, "files": ST.files, "dirs": ST.dirs, "bytes": ST.bytes_,
                                        "errors": ST.errors, "current": ST.current, "root": ST.root_path,
                                        "scan_id": ST.scan_id, "disk": ST.disk, "threads": ST.threads, "kind": ST.kind, "light": ST.light,
                                        "elapsed": (time.time() - ST.started) if ST.scanning else ST.elapsed})
            if u.path == "/api/tree":
                return self._send(200, api_tree(g("path", ST.root_path or "")))
            if u.path == "/api/files":
                return self._send(200, api_files(q))
            if u.path == "/api/types":
                return self._send(200, api_types(g("path", ST.root_path or "")))
            if u.path == "/api/similar":
                return self._send(200, api_similar(q))
            if u.path == "/api/filters":
                return self._send(200, FLT)
            if u.path == "/api/dups/status":
                return self._send(200, DUP)
            if u.path == "/api/temp/status":
                return self._send(200, temp_status())
            if u.path == "/api/hq/status":
                return self._send(200, HQ)
            if u.path == "/api/hh/status":
                return self._send(200, HH)
            if u.path == "/api/browse":
                return self._send(200, api_browse(g("path")))
            self._send(404, {"error": "nao encontrado"})
        except ApiError as e:
            self._send(400, {"error": str(e)})
        except Exception as e:  # noqa
            self._send(500, {"error": "%s: %s" % (type(e).__name__, e)})

    def do_POST(self):
        if not self._host_ok():
            return self._send(403, {"error": "host invalido"})
        origin = self.headers.get("Origin")
        if origin and origin not in ("http://127.0.0.1:%d" % PORT, "http://localhost:%d" % PORT):
            return self._send(403, {"error": "origem invalida"})
        if self.headers.get("X-Token") != TOKEN:
            return self._send(403, {"error": "token invalido"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            p = urlparse(self.path).path
            if p == "/api/scan":
                start_scan(body.get("path", ""), bool(body.get("light")))
                return self._send(200, {})
            if p == "/api/filters":
                return self._send(200, flt_set(body))
            if p == "/api/cancel":
                ST.cancel = True
                return self._send(200, {})
            if p == "/api/dups":
                start_dups(body.get("path") or ST.root_path, body.get("min_mb", 1))
                return self._send(200, {})
            if p == "/api/temp":
                temp_start() if body.get("on") else temp_stop()
                return self._send(200, {})
            if p == "/api/hq/start":
                hq_start()
                return self._send(200, {})
            if p == "/api/hh/start":
                hh_start(body.get("path", ""))
                return self._send(200, {})
            if p == "/api/hh/cancel":
                hh_cancel()
                return self._send(200, {})
            if p == "/api/reveal_many":
                return self._send(200, api_reveal_many(body.get("paths", [])))
            if p == "/api/reveal":
                return self._send(200, api_reveal(body.get("path", ""), body.get("open", False)))
            if p == "/api/quit":
                self._send(200, {})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            self._send(404, {"error": "nao encontrado"})
        except ApiError as e:
            self._send(400, {"error": str(e)})
        except Exception as e:  # noqa
            self._send(500, {"error": "%s: %s" % (type(e).__name__, e)})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False  # no Windows, True deixaria dois programas dividirem a mesma porta

    def server_bind(self):
        if IS_WIN and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def main():
    global PORT
    srv = None
    for port in range(8765, 8800):
        try:
            srv = Server(("127.0.0.1", port), Handler)
            PORT = port
            break
        except OSError:
            continue
    if srv is None:
        print("Nao consegui abrir uma porta local.")
        return
    url = "http://127.0.0.1:%d/" % PORT
    print("Antares Archeo rodando em", url)
    print("Deixe esta janela aberta. Para encerrar: feche-a, use Ctrl+C ou o botao 'Encerrar' na pagina.")
    if "--no-browser" not in sys.argv:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


HTML = r"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>Antares Archeo - Gerenciador de arquivos</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A//www.w3.org/2000/svg%22%20viewBox%3D%220%200%2064%2064%22%20width%3D%2264%22%20height%3D%2264%22%3E%3Cdefs%3E%3ClinearGradient%20id%3D%22agf%22%20x1%3D%228%22%20y1%3D%226%22%20x2%3D%2256%22%20y2%3D%2260%22%20gradientUnits%3D%22userSpaceOnUse%22%3E%3Cstop%20offset%3D%220%22%20stop-color%3D%22%23fb923c%22/%3E%3Cstop%20offset%3D%221%22%20stop-color%3D%22%23ef4444%22/%3E%3C/linearGradient%3E%3C/defs%3E%3Cpath%20d%3D%22M32.00%206.00%20L33.76%2020.75%20L40.49%2016.51%20L36.25%2023.24%20L51.00%2025.00%20L36.25%2026.76%20L40.49%2033.49%20L33.76%2029.25%20L32.00%2044.00%20L30.24%2029.25%20L23.51%2033.49%20L27.75%2026.76%20L13.00%2025.00%20L27.75%2023.24%20L23.51%2016.51%20L30.24%2020.75%20Z%22%20fill%3D%22url%28%23agf%29%22%20stroke%3D%22url%28%23agf%29%22%20stroke-width%3D%220.8%22%20stroke-linejoin%3D%22round%22/%3E%3Cpath%20d%3D%22M11%2038%20V52%20a6%206%200%200%200%206%206%20H47%20a6%206%200%200%200%206%20-6%20V38%22%20fill%3D%22none%22%20stroke%3D%22url%28%23agf%29%22%20stroke-width%3D%224.2%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22/%3E%3Cpath%20d%3D%22M24%2050%20H40%22%20stroke%3D%22url%28%23agf%29%22%20stroke-width%3D%223.6%22%20stroke-linecap%3D%22round%22/%3E%3C/svg%3E">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0a0a0a;--pn:#141414;--pn2:#1f1f1f;--tx:#e8ebf5;--mut:#8f98b3;--bd:#2c2c2c;--ac:#38bdf8;--danger:#f43f5e}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.45 Segoe UI,system-ui,sans-serif;padding-bottom:90px}
button,input,select{font:inherit;color:var(--tx);background:var(--pn2);border:1px solid var(--bd);border-radius:8px;padding:7px 12px}
button{cursor:pointer}button:hover{border-color:var(--ac)}button.primary{background:var(--ac);color:#04121f;border-color:var(--ac);font-weight:600}
button.danger{background:var(--danger);border-color:var(--danger);color:#fff}button:disabled{opacity:.45;cursor:default}
input[type=color]{padding:0;width:34px;height:32px}
header{padding:12px 20px;background:var(--pn);border-bottom:1px solid var(--bd);display:flex;gap:10px;flex-wrap:wrap;align-items:center;position:sticky;top:0;z-index:30}
header h1{font-size:17px;margin:0 8px 0 0}
#path{flex:1;min-width:260px}
.wrap{padding:16px 20px;max-width:1500px;margin:auto}
.panel{background:var(--pn);border:1px solid var(--bd);border-radius:12px;padding:16px;margin-bottom:16px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.grow{flex:1}
.mut{color:var(--mut)}.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px}
.tabs button.on{background:var(--ac);color:#04121f;border-color:var(--ac);font-weight:600}
.crumbs a{color:var(--ac);cursor:pointer;text-decoration:none}.crumbs a:hover{text-decoration:underline}
.diskbar{height:10px;border-radius:6px;background:#050505;overflow:hidden;margin-top:6px}.diskbar div{height:100%}
table{width:100%;border-collapse:collapse}th{text-align:left;color:var(--mut);font-weight:500;padding:6px 8px;border-bottom:1px solid var(--bd);cursor:pointer;white-space:nowrap;user-select:none}
td{padding:6px 8px;border-bottom:1px solid #232323;vertical-align:middle}tr:hover td{background:#1a1a1a}
td.n{text-align:right;white-space:nowrap}.path{color:var(--mut);font-size:12px;word-break:break-all}
.nm{cursor:pointer}.nm.d{color:#7dd3fc}.minibar{height:4px;border-radius:3px;margin-top:3px}
.ic{padding:2px 7px;border-radius:6px}
#selbar{position:fixed;left:0;right:0;bottom:0;background:#000000ee;border-top:1px solid var(--ac);padding:12px 20px;display:none;gap:10px;align-items:center;z-index:20;backdrop-filter:blur(6px)}
.charts{display:flex;gap:24px;flex-wrap:wrap;align-items:center}
.donut{width:340px;height:340px;flex:none}.seg{cursor:pointer;stroke:var(--pn);stroke-width:2;transition:opacity .12s}.seg:hover{opacity:.82;stroke:#fff}
.seglbl{fill:#fff;font-size:12px;font-weight:700;text-anchor:middle;dominant-baseline:middle;pointer-events:none;paint-order:stroke;stroke:#0006;stroke-width:3px}
.cpct{fill:#fff;font-size:34px;font-weight:700;text-anchor:middle}.csub{fill:var(--mut);font-size:13px;text-anchor:middle}
.legend{flex:1;min-width:260px;max-height:340px;overflow:auto}.lg{display:flex;gap:8px;align-items:center;padding:4px 6px;border-radius:6px;cursor:pointer}.lg:hover{background:var(--pn2)}
.sw{width:12px;height:12px;border-radius:3px;flex:none}.lg .t{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.hb{display:grid;grid-template-columns:200px 1fr 150px;gap:8px 10px;align-items:center;width:100%}.hb .lab{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-align:right;cursor:pointer}
.hb .tr{background:#050505;border-radius:5px;height:22px}.hb .fill{height:100%;border-radius:5px;cursor:pointer}
.vb{display:flex;align-items:flex-end;gap:10px;height:360px;width:100%;padding-top:10px}.vb .col{flex:1;display:flex;flex-direction:column;justify-content:flex-end;height:100%;align-items:stretch;min-width:0}
.vb .bar{border-radius:6px 6px 0 0;cursor:pointer}.vb .v{text-align:center;font-size:12px;margin-bottom:3px}.vb .l{font-size:12px;text-align:center;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-top:5px;color:var(--mut)}
.tm{position:relative;width:100%;height:420px;border-radius:8px;overflow:hidden}.tm div{position:absolute;border:2px solid var(--pn);border-radius:6px;overflow:hidden;padding:5px 7px;font-size:12px;color:#fff;text-shadow:0 1px 3px #0009;cursor:pointer}.tm div:hover{filter:brightness(1.15);border-color:#fff}
#tip{position:fixed;pointer-events:none;background:#000d;border:1px solid var(--bd);padding:7px 10px;border-radius:8px;font-size:12px;z-index:60;display:none;max-width:380px;word-break:break-all}
.modal{position:fixed;inset:0;background:#000a;z-index:50;display:flex;align-items:center;justify-content:center}
.dlg{background:var(--pn);border:1px solid var(--bd);border-radius:14px;padding:18px;width:min(720px,94vw);max-height:90vh;display:flex;flex-direction:column;gap:10px}
.dlg h3{margin:0}.pklist{overflow:auto;border:1px solid var(--bd);border-radius:8px;height:300px}.pklist div{padding:6px 10px;cursor:pointer;border-bottom:1px solid #232323}.pklist div:hover{background:var(--pn2)}
.chips{display:flex;gap:6px;flex-wrap:wrap}.chips button{padding:3px 10px;font-size:12px}
.toast{position:fixed;top:16px;right:16px;background:var(--pn2);border:1px solid var(--ac);padding:10px 16px;border-radius:10px;z-index:80;max-width:480px;white-space:pre-wrap}
.toast.err{border-color:var(--danger)}
.dbody{white-space:pre-wrap;word-break:break-all;margin:0;max-height:50vh;overflow:auto;font:13px/1.5 Segoe UI,system-ui,sans-serif;color:var(--tx)}
.grp{border:1px solid var(--bd);border-radius:10px;margin-bottom:12px;overflow:hidden}.grp .gh{background:var(--pn2);padding:8px 12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.prog{height:8px;border-radius:5px;background:#050505;overflow:hidden}.prog div{height:100%;background:var(--ac);transition:width .3s}
input[type=checkbox]{width:16px;height:16px;accent-color:var(--ac)}
.logo{display:flex;align-items:center;line-height:0}
.brand{margin-bottom:12px;display:flex;align-items:center;gap:14px}.brand .bl{line-height:0}.brand .bn{font-size:26px;font-weight:700;letter-spacing:.5px;background:linear-gradient(90deg,#fb923c,#ef4444);-webkit-background-clip:text;background-clip:text;color:transparent}.brand .bs{color:var(--mut);font-size:14px;margin-top:2px}
.iconbtn{padding:6px 11px;font-size:16px;line-height:1.1}
.iconbtn.cancel{background:#dc2626;border-color:#dc2626;color:#fff;font-weight:700}.iconbtn.cancel:hover{background:#ef4444;border-color:#ef4444}
*:focus,*:focus-visible{outline:none !important}*{-webkit-tap-highlight-color:transparent}
body{user-select:none;-webkit-user-select:none}.path,input,textarea,pre,.dbody{user-select:text;-webkit-user-select:text}
svg,svg *{outline:none}
.menuwrap{position:relative}
.menu{position:absolute;top:calc(100% + 8px);left:0;min-width:250px;background:var(--pn);border:1px solid var(--bd);border-radius:12px;padding:6px;z-index:60;box-shadow:0 12px 32px #000b}
.menu.right{left:auto;right:0}.menu[hidden]{display:none}
.menu .mi{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:8px;cursor:pointer;white-space:nowrap}
.menu .mi:hover{background:var(--pn2)}.menu hr{border:0;border-top:1px solid var(--bd);margin:6px 4px}
.menu .grad{width:52px;height:10px;border-radius:5px;flex:none}
.menu .badge{margin-left:auto;font-size:11px;padding:1px 9px;border-radius:10px;background:#2a2a2a;color:var(--mut)}
.menu .badge:empty{display:none}.menu .badge.on{background:var(--ac);color:#04121f;font-weight:600}
.rightbox{margin-left:auto;display:flex;gap:10px;align-items:center}
.temps{display:flex;gap:6px;align-items:center;font-size:13px;white-space:nowrap}
.chip{padding:4px 12px;border-radius:14px;font-size:12px;border-color:var(--ac);color:var(--ac)}
.wb{font-size:10px;font-weight:700;letter-spacing:.4px;padding:1px 8px;border-radius:10px;margin-left:8px;white-space:nowrap;border:1px solid;vertical-align:middle}
.wb.windows{color:#fecaca;background:#7f1d1d66;border-color:#ef4444}.wb.programa,.wb.dados{color:#fde68a;background:#78350f66;border-color:#f59e0b}
.winbanner{border:1px solid #ef4444;background:#450a0a88;color:#fecaca;border-radius:12px;padding:12px 16px;margin-bottom:14px;line-height:1.5}
.warnsel{color:#fca5a5;font-size:13px;margin-left:14px}
input.ck:disabled{opacity:.35;cursor:not-allowed}
.wb.hasb{color:#fde68a;background:#78350f66;border-color:#f59e0b}
.fbanner{border:1px solid #f59e0b;background:#78350f55;color:#fde68a;border-radius:12px;padding:10px 16px;margin-bottom:10px;line-height:1.5}
.fnote{color:var(--mut,#9aa);font-size:13px;margin:0 4px 10px}
.fsec{margin-bottom:16px}.fsec h3{margin:0 0 2px;font-size:15px}.fsec .mut{font-size:12.5px}
.fchips{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0;min-height:28px}
.fchip{display:inline-flex;align-items:center;gap:6px;background:#334155;border:1px solid #475569;border-radius:14px;padding:2px 4px 2px 10px;font-size:13px}
.fchip button{background:none;border:0;color:inherit;cursor:pointer;font-size:14px;padding:0 6px}
.fpre{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}.fpre button{font-size:12px;padding:3px 9px}
.ico{width:1.15em;height:1.15em;vertical-align:-.2em;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round;flex:none}
.fmodes{display:flex;gap:8px;flex-wrap:wrap}.fmode{display:inline-flex;align-items:center;gap:8px;padding:8px 14px}
.fmode.on{background:var(--ac);color:#04121f;border-color:var(--ac);font-weight:600}
.fcount{background:#0000003a;border-radius:10px;padding:0 8px;font-size:12px;font-weight:700}
.fsel{margin:10px 0 6px}.fcat{margin:10px 0}.fcrow{display:flex;gap:14px;align-items:flex-start;padding:9px 0;border-top:1px solid #ffffff14}
.fcname{width:220px;flex:none}.flink{color:var(--ac);font-size:12px;margin-right:12px;cursor:pointer}.flink:hover{text-decoration:underline}
.fcx{display:flex;flex-wrap:wrap;gap:6px}.ftog{padding:3px 11px;font-size:13px;border-radius:14px}
.ftog.on{background:#16a34a;border-color:#16a34a;color:#fff;font-weight:600}
.tabs button,.fmode,.menu .mi,button.primary{display:inline-flex;align-items:center;gap:6px}
.menu .mi{display:flex}.wb{display:inline-flex;align-items:center;gap:4px}
header{z-index:100}.menu{max-width:calc(100vw - 16px)}.menu .mi{min-height:40px}
@media(max-width:760px){
 #path{min-width:100%;flex:1 1 100%}
 .menu,.menu.right{position:fixed;left:8px;right:8px;top:auto;bottom:8px;min-width:0;max-width:none;max-height:75vh;overflow:auto;z-index:300;box-shadow:0 0 0 100vmax #0009,0 12px 32px #000b}
 .menu .mi{min-height:52px;font-size:15px}
 header button{min-height:40px}
}
</style></head><body>
<header>
  <span class="logo" title="Antares Archeo - Gerenciador de arquivos"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="30" height="30"><defs><linearGradient id="agh" x1="8" y1="6" x2="56" y2="60" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#fb923c"/><stop offset="1" stop-color="#ef4444"/></linearGradient></defs><path d="M32.00 6.00 L33.76 20.75 L40.49 16.51 L36.25 23.24 L51.00 25.00 L36.25 26.76 L40.49 33.49 L33.76 29.25 L32.00 44.00 L30.24 29.25 L23.51 33.49 L27.75 26.76 L13.00 25.00 L27.75 23.24 L23.51 16.51 L30.24 20.75 Z" fill="url(#agh)" stroke="url(#agh)" stroke-width="0.8" stroke-linejoin="round"/><path d="M11 38 V52 a6 6 0 0 0 6 6 H47 a6 6 0 0 0 6 -6 V38" fill="none" stroke="url(#agh)" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/><path d="M24 50 H40" stroke="url(#agh)" stroke-width="3.6" stroke-linecap="round"/></svg></span>
  <input id="path" list="recent" placeholder="Digite um caminho (ex.: C:\  ou  \\servidor\pasta  ou  Z:\) ou clique em Procurar">
  <datalist id="recent"></datalist>
  <button id="bBrowse"><i data-ic="folder"></i> Procurar…</button>
  <button class="primary" id="bScan"><i data-ic="search"></i> Analisar</button>
  <button id="bCancel" class="iconbtn cancel" title="Cancelar a análise" style="display:none"><i data-ic="x"></i></button>
  <button id="bRescan" class="iconbtn" title="Reanalisar"><i data-ic="refresh"></i></button>
  <div class="menuwrap"><button id="bColors" title="Degradê dos gráficos"><i data-ic="palette"></i> Cores <i data-ic="caretdn"></i></button><div id="mColors" class="menu" hidden></div></div>
  <div class="rightbox">
  <button id="hhChip" class="chip" style="display:none" title="Verificação pesada em andamento: clique para ver"></button>
  <span id="temps" class="temps" style="display:none"></span>
  <div class="menuwrap"><button id="bOpts" class="iconbtn" title="Opções"><i data-ic="sliders"></i></button><div id="mOpts" class="menu right" hidden></div></div>
  <button id="bQuit" title="Encerrar o programa"><i data-ic="exit"></i> Encerrar</button>
  </div>
</header>
<div class="wrap">
  <div id="prog" class="panel" style="display:none"></div>
  <div id="main"><div class="panel mut"><div class="brand"><span class="bl"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="60" height="60"><defs><linearGradient id="agw" x1="8" y1="6" x2="56" y2="60" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#fb923c"/><stop offset="1" stop-color="#ef4444"/></linearGradient></defs><path d="M32.00 6.00 L33.76 20.75 L40.49 16.51 L36.25 23.24 L51.00 25.00 L36.25 26.76 L40.49 33.49 L33.76 29.25 L32.00 44.00 L30.24 29.25 L23.51 33.49 L27.75 26.76 L13.00 25.00 L27.75 23.24 L23.51 16.51 L30.24 20.75 Z" fill="url(#agw)" stroke="url(#agw)" stroke-width="0.8" stroke-linejoin="round"/><path d="M11 38 V52 a6 6 0 0 0 6 6 H47 a6 6 0 0 0 6 -6 V38" fill="none" stroke="url(#agw)" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/><path d="M24 50 H40" stroke="url(#agw)" stroke-width="3.6" stroke-linecap="round"/></svg></span><div><div class="bn">Antares Archeo</div><div class="bs">Gerenciador de arquivos</div></div></div>Escolha uma pasta ou unidade acima e clique em <b>Analisar</b>. Você pode analisar o disco C: inteiro, uma pasta, ou o servidor de rede (ex.: <code>Z:\</code>).<br>O navegador é só a tela: o programa roda no seu computador e <b>nada sai para a internet</b>.</div></div>
</div>
<div id="selbar"></div><div id="tip"></div>
<script>
const TOKEN="__TOKEN__";
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function fmt(b){if(b<1024)return b+' B';const u=['KB','MB','GB','TB','PB'];let i=-1;do{b/=1024;i++}while(b>=1024&&i<u.length-1);return b.toFixed(b>=100?0:b>=10?1:2).replace('.',',')+' '+u[i]}
const fdate=t=>t?new Date(t*1000).toLocaleDateString('pt-BR'):'';
const trunc=(s,n)=>s.length>n?s.slice(0,n-1)+'…':s;
async function api(p,body){const o=body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-Token':TOKEN},body:JSON.stringify(body)};const r=await fetch(p,o);const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||r.statusText);return j}
/* janelas proprias da pagina (o navegador pode bloquear confirm/alert/prompt) */
function ask({title,body='',ok='OK',danger=false,cancel=true,input=null,must=null,cancelText='Cancelar'}){return new Promise(res=>{
 const m=document.createElement('div');m.className='modal';m.style.zIndex=90;
 m.innerHTML=`<div class="dlg"><h3>${esc(title)}</h3><pre class="dbody">${esc(body)}</pre>${input!==null?`<input id="aiv" placeholder="${esc(input)}" autocomplete="off">`:''}<div class="row"><span class="grow"></span>${cancel?`<button id="aNo">${esc(cancelText)}</button>`:''}<button id="aOk" class="${danger?'danger':'primary'}">${esc(ok)}</button></div></div>`;
 document.body.appendChild(m);const iv=m.querySelector('#aiv'),b=m.querySelector('#aOk');
 const chk=()=>{if(must!==null)b.disabled=!iv||iv.value.trim().toUpperCase()!==must};chk();if(iv){iv.oninput=chk;iv.focus();iv.onkeydown=e=>{if(e.key==='Enter'&&!b.disabled)b.click()}}else b.focus();
 const done=v=>{m.remove();res(v)};b.onclick=()=>done(iv?iv.value:true);const n=m.querySelector('#aNo');if(n)n.onclick=()=>done(null);
 m.addEventListener('keydown',e=>{if(e.key==='Escape')done(null)})})}
const note=(title,body)=>ask({title,body,cancel:false});
function toast(m,err){const d=document.createElement('div');d.className='toast'+(err?' err':'');d.textContent=m;document.body.appendChild(d);setTimeout(()=>d.remove(),err?7000:3500)}

/* a PRIMEIRA cor é a do item mais pesado: tons mais escuros = mais pesado, mais claros = mais leve */
if(localStorage.palV!=='2'){localStorage.removeItem('pal');localStorage.removeItem('c1');localStorage.removeItem('c2');localStorage.palV='2'}
const PALS={'Oceano':['#8b5cf6','#3b82f6','#22d3ee'],'Pôr do sol':['#7e22ce','#e11d48','#f97316','#fde047'],'Floresta':['#0f766e','#22c55e','#bef264'],'Neon':['#4ade80','#22d3ee','#f0abfc'],'Vulcão':['#9b1c1c','#c2410c','#f97316','#fef08a'],'Uva':['#3730a3','#a855f7','#f9a8d4'],'Gelo':['#1e40af','#38bdf8','#bae6fd'],'Personalizado':[]};
const ICP={
folder:'<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
folderopen:'<path d="M3 18V7a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v2"/><path d="M3 18l3-8h16l-3 8z"/>',
file:'<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
search:'<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
x:'<path d="M6 6l12 12M18 6L6 18"/>',
refresh:'<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
palette:'<path d="M12 3a9 9 0 1 0 0 18c1.2 0 1.6-.9 1.2-1.7-.3-.8 0-1.8 1.3-1.8H17a4 4 0 0 0 4-4c0-5-4-10.5-9-10.5z"/><circle cx="7.5" cy="11" r="1"/><circle cx="10" cy="7" r="1"/><circle cx="15" cy="7.5" r="1"/>',
sliders:'<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h9M17 18h3"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="15" cy="18" r="2"/>',
exit:'<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="M16 17l5-5-5-5M21 12H9"/>',
leaf:'<path d="M5 19C5 9 11 4 20 4c0 9-5 15-15 15z"/><path d="M5 19c2-5 5-8 9-10"/>',
therm:'<path d="M14 14.8V5a2 2 0 0 0-4 0v9.8a4 4 0 1 0 4 0z"/>',
pulse:'<path d="M3 12h4l3-8 4 16 3-8h4"/>',
scan:'<path d="M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2M7 12h10"/>',
disk:'<path d="M3 14h18"/><path d="M5 6h14l2 8v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4z"/><path d="M7 17h.01M11 17h.01"/>',
down:'<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
up:'<path d="M12 19V5M6 11l6-6 6 6"/>',
copy:'<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
abc:'<path d="M4 7V5h16v2M12 5v14M9 19h6"/>',
shield:'<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
checksq:'<path d="M9 11l3 3 8-8"/><path d="M20 12v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h9"/>',
warn:'<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18h.01"/>',
eyeoff:'<path d="M3 3l18 18"/><path d="M10.6 10.6a2 2 0 0 0 2.8 2.8"/><path d="M9.9 5.1A10 10 0 0 1 12 5c6 0 10 7 10 7a17 17 0 0 1-3.2 4M6.6 6.6A17 17 0 0 0 2 12s4 7 10 7a9.7 9.7 0 0 0 4-.9"/>',
ban:'<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
target:'<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/>',
ext:'<path d="M7 17L17 7M8 7h9v9"/>',
clip:'<rect x="8" y="3" width="8" height="4" rx="1"/><path d="M16 5h2a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h2"/>',
donut:'<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/>',
hbar:'<path d="M4 6h12M4 12h16M4 18h8"/>',
vbar:'<path d="M6 20V10M12 20V4M18 20v-7"/>',
tm:'<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M12 3v18M12 12h9"/>',
caretdn:'<path d="M6 9l6 6 6-6"/>',
caretup:'<path d="M6 15l6-6 6 6"/>',
check:'<circle cx="12" cy="12" r="9"/><path d="M8 12l3 3 5-6"/>',
right:'<path d="M5 12h14M13 6l6 6-6 6"/>'};
const IC=(n,z)=>`<svg class="ico" viewBox="0 0 24 24" ${z?`style="width:${z}px;height:${z}px"`:''} aria-hidden="true">${ICP[n]||''}</svg>`;
document.querySelectorAll('[data-ic]').forEach(e=>{e.outerHTML=IC(e.dataset.ic)});
const S={cur:null,root:null,data:null,chart:localStorage.chart||'donut',pal:localStorage.pal||'Oceano',c1:localStorage.c1||'#a855f7',c2:localStorage.c2||'#22d3ee',tab:'folder',sel:new Map(),sort:{k:'size',d:-1},status:null,loaded:-1,
 f:{min:100,q:'',ext:'',older:'',cat:'',rows:null},dups:null,sim:null,types:null,lastDest:localStorage.lastDest||''};
const stops=()=>S.pal==='Personalizado'?[S.c1,S.c2]:PALS[S.pal];
const h2r=h=>{h=h.replace('#','');return[0,2,4].map(i=>parseInt(h.substr(i,2),16))};
function colorAt(i,n){const st=stops();const t=n<=1?0:i/(n-1);const x=t*(st.length-1);const k=Math.min(Math.floor(x),st.length-2);const f=x-k;const a=h2r(st[k]),b=h2r(st[k+1]);return'rgb('+a.map((v,j)=>Math.round(v+(b[j]-v)*f)).join(',')+')'}
const gradCss=()=>'linear-gradient(90deg,'+stops().join(',')+')';

/* ---------- cabecalho ---------- */
const LIGHT={on:localStorage.light==='1'};
let TEMPON=false,TEMPT=null;
function setLight(v){LIGHT.on=v;localStorage.light=v?'1':'0'}
const menuIds=['mColors','mOpts'];
function closeMenus(except){menuIds.forEach(id=>{if(id!==except)$('#'+id).hidden=true});if(except!=='mOpts')$('#tip').style.display='none'}
document.addEventListener('click',e=>{if(!e.target.closest('.menuwrap'))closeMenus()});
function tipShow(html,e){const t=$('#tip');t.innerHTML=html;t.style.display='block';t.style.left=Math.min(e.clientX+14,innerWidth-390)+'px';t.style.top=(e.clientY+18)+'px'}

/* --- cores --- */
function buildColors(){const mk=(k,cols)=>`<div class="mi" data-pal="${esc(k)}"><span class="grad" style="background:linear-gradient(90deg,${cols.join(',')})"></span>${esc(k)}<span class="badge ${S.pal===k?'on':''}">${S.pal===k?'em uso':''}</span></div>`;
 $('#mColors').innerHTML=Object.keys(PALS).filter(k=>k!=='Personalizado').map(k=>mk(k,PALS[k])).join('')+'<hr>'+mk('Personalizado',[S.c1,S.c2]).replace('>Personalizado<','>Personalizado…<')}
$('#bColors').onclick=e=>{e.stopPropagation();const m=$('#mColors');const abrir=m.hidden;closeMenus(abrir?'mColors':'');if(abrir){buildColors();m.hidden=false}else m.hidden=true};
$('#mColors').onclick=e=>{const it=e.target.closest('[data-pal]');if(!it)return;closeMenus();if(it.dataset.pal==='Personalizado')customColors();else setPal(it.dataset.pal)};
function setPal(k){S.pal=k;localStorage.pal=k;render()}
function customColors(){const m=document.createElement('div');m.className='modal';m.style.zIndex=90;
 m.innerHTML=`<div class="dlg" style="width:min(460px,94vw)"><h3>Cores personalizadas</h3><div class="mut">Escolha duas cores: o item mais pesado fica com a primeira, o mais leve com a segunda, e os demais recebem tons intermediários.</div><div class="row" style="gap:22px"><label>Mais pesado <input type="color" id="cc1" value="${S.c1}"></label><label>Mais leve <input type="color" id="cc2" value="${S.c2}"></label></div><div id="ccprev" style="height:16px;border-radius:8px"></div><div class="row"><span class="grow"></span><button id="ccNo">Cancelar</button><button class="primary" id="ccOk">Aplicar</button></div></div>`;
 document.body.appendChild(m);const q=s=>m.querySelector(s);const prev=()=>q('#ccprev').style.background='linear-gradient(90deg,'+q('#cc1').value+','+q('#cc2').value+')';prev();
 q('#cc1').oninput=prev;q('#cc2').oninput=prev;q('#ccNo').onclick=()=>m.remove();
 q('#ccOk').onclick=()=>{S.c1=q('#cc1').value;S.c2=q('#cc2').value;localStorage.c1=S.c1;localStorage.c2=S.c2;m.remove();setPal('Personalizado')}}

/* --- menu de opcoes (canto direito) --- */
const OPTS={
 light:{ic:'leaf',nome:'Modo leve',toggle:true,on:()=>LIGHT.on,
  tip:'<b>Modo leve</b><br>Analisa com <b>1 leitura por vez</b> e prioridade baixa. Demora mais, mas deixa o computador mais livre.<br>Bom para PCs fracos ou para você usar o PC enquanto a análise roda.<br><span class="mut">Desligado (padrão): 4 leituras em paralelo (2 se o disco for HDD).</span>',
  confirm:'O Modo leve analisa com 1 leitura por vez e prioridade baixa. A análise demora mais, mas deixa o computador mais livre.\n\nVale a partir da próxima análise.',ok:'Ativar'},
 temp:{ic:'therm',nome:'Temperatura',toggle:true,on:()=>TEMPON,
  tip:'<b>Temperatura em tempo real</b><br>Mostra aqui no topo a temperatura do <b>disco</b>, atualizada a cada poucos segundos.<br><span class="mut">O Windows pede permissão de administrador só para ler os sensores. Nada é alterado.</span>',
  confirm:'Vou mostrar a temperatura do disco em tempo real, aqui no topo.\n\nO Windows vai pedir permissão de administrador, só para LER os sensores. Nada é alterado.',ok:'Ativar'},
 hq:{ic:'pulse',nome:'Verificação leve do disco',
  tip:'<b>Verificação leve</b> (rápida, 10 a 20 s)<br>Lê o relatório de saúde do disco: status geral, temperatura, desgaste, horas ligado, erros e se o volume está marcado para verificação.<br><span class="mut">Pede permissão de administrador para os detalhes; se recusar, mostra só o status geral. Só leitura.</span>',
  confirm:'Vou ler o relatório de saúde do disco (status geral, temperatura, desgaste, horas ligado e erros). Leva uns 10 a 20 segundos.\n\nO Windows vai pedir permissão de administrador para ler os detalhes. Se você recusar, mostro só o status geral. Nada é alterado.',ok:'Verificar'},
 hh:{ic:'scan',nome:'Verificação pesada do disco',
  tip:'<b>Verificação pesada</b> (demorada)<br>Roda o <b>chkdsk em modo de exame</b> no disco que você está analisando: procura erros no sistema de arquivos e <b>NÃO corrige nada</b>.<br><span class="mut">Pode levar de minutos a mais de meia hora e usa bastante o disco.<br><b>Cuidado:</b> se o disco já estiver com defeito (barulhos, travamentos, erros), evite repetir esta verificação várias vezes; ler o disco inteiro de uma vez exige bastante dele e, num HDD com problema, pode piorar a falha. Faça backup antes. Em disco saudável não há problema. Pede permissão de administrador. Dá para cancelar.<br>Se o chkdsk não puder examinar o disco neste PC, faço um <b>teste de leitura</b> de todos os arquivos (só leitura).</span>',
  confirm:'Vou rodar o chkdsk em modo de exame no disco @DRV@. Ele só PROCURA erros no sistema de arquivos e NÃO corrige nada.\n\nPode levar de alguns minutos a mais de meia hora e usa bastante o disco. ATENÇÃO: se o disco já estiver com defeito (barulhos, travamentos, erros), evite repetir esta verificação várias vezes, porque ler tudo de uma vez exige bastante do disco e, num HDD com problema, pode piorar a falha. Faça backup antes. Em disco saudável não há problema.\n\nO Windows vai pedir permissão de administrador. Se o chkdsk não puder examinar este disco, faço um teste de leitura de todos os arquivos no lugar (só leitura). Você pode cancelar quando quiser.',ok:'Iniciar'}};
function buildOpts(){$('#mOpts').innerHTML=Object.entries(OPTS).map(([k,o])=>`<div class="mi" data-opt="${k}"><span>${IC(o.ic)}</span> ${o.nome}${o.toggle?`<span class="badge ${o.on()?'on':''}">${o.on()?'ligado':'desligado'}</span>`:''}</div>`).join('')}
$('#bOpts').onclick=e=>{e.stopPropagation();const m=$('#mOpts');const abrir=m.hidden;closeMenus(abrir?'mOpts':'');if(abrir){buildOpts();m.hidden=false}else{m.hidden=true;$('#tip').style.display='none'}};
$('#mOpts').onmouseover=e=>{const it=e.target.closest('[data-opt]');if(it)tipShow(OPTS[it.dataset.opt].tip,e)};
$('#mOpts').onmouseleave=()=>{$('#tip').style.display='none'};
$('#mOpts').onclick=e=>{const it=e.target.closest('[data-opt]');if(!it)return;closeMenus();optAction(it.dataset.opt)};
const heavyDrive=()=>{const r=(S.status&&S.status.root)||'C:';return /^[A-Za-z]:/.test(r)?r.slice(0,2).toUpperCase():'C:'};
async function optAction(id){const o=OPTS[id];
 if(id==='light'){if(LIGHT.on){setLight(false);return toast('Modo leve desligado.')}
  if(!await ask({title:'Ativar o Modo leve?',body:o.confirm,ok:o.ok}))return;setLight(true);return toast('Modo leve ligado: vale para a próxima análise.')}
 if(id==='temp'){if(TEMPON){try{await api('/api/temp',{on:false})}catch(e){}TEMPON=false;renderTemps();return toast('Temperatura desligada.')}
  if(!await ask({title:'Mostrar a temperatura?',body:o.confirm,ok:o.ok}))return;
  try{await api('/api/temp',{on:true});TEMPON=true;renderTemps();pollTemp()}catch(e){toast(e.message,1)}return}
 if(id==='hq'){if(!await ask({title:'Fazer a verificação leve do disco?',body:o.confirm,ok:o.ok}))return;return runQuick()}
 if(id==='hh'){const d=heavyDrive();if(!await ask({title:'Fazer a verificação pesada do disco '+d+'?',body:o.confirm.replace('@DRV@',d),ok:o.ok}))return;
  try{await api('/api/hh/start',{path:d+'\\'});showHeavy()}catch(e){toast(e.message,1)}}}

/* --- temperatura em tempo real --- */
async function pollTemp(){clearTimeout(TEMPT);if(!TEMPON)return;let s;try{s=await api('/api/temp/status')}catch(e){TEMPT=setTimeout(pollTemp,4000);return}
 if(s.state==='denied'||s.state==='error'){TEMPON=false;renderTemps(s);return toast(s.note||'Não foi possível ler a temperatura.',1)}
 renderTemps(s);TEMPT=setTimeout(pollTemp,3000)}
function renderTemps(s){const el=$('#temps');if(!TEMPON){el.style.display='none';return}el.style.display='';
 if(!s||s.state==='asking'||s.age===null||s.age===undefined){el.innerHTML='<span class="mut">'+IC('therm')+' aguardando permissão e a primeira leitura…</span>';return}
 const col=v=>v>=60?'#f87171':v>=50?'#fbbf24':'#86efac';
 const d=s.disk!=null?`<span style="color:${col(s.disk)}">${IC('disk')} Disco ${s.disk} °C</span>`:'<span class="mut">'+IC('disk')+' Disco —</span>';
 el.innerHTML=IC('therm')+' '+d+(s.age>20?' <span class="mut">(sem atualização)</span>':'')}

/* --- relatorio visual da verificacao leve (SVG; da para baixar como imagem) --- */
const SCOL={ok:'#22c55e',warn:'#f59e0b',bad:'#ef4444',unk:'#8f98b3'};
const STXT={ok:'Saudável',warn:'Atenção',bad:'Problema',unk:'Sem informação'};
const svgT=(x,y,t,size,color,bold,anchor)=>`<text x="${x}" y="${y+size}" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="${size}" font-weight="${bold?700:400}" fill="${color}" text-anchor="${anchor||'start'}">${esc(t)}</text>`;
function gaugeSvg(cx,cy,val,vmax,color,txt,r){r=r||82;const a0=150*Math.PI/180,sw=240*Math.PI/180;let g=`<path d="${arc(cx,cy,r-14,r,a0,a0+sw)}" fill="#2a2a2a"/>`;
 if(val!=null){const f=Math.max(0.012,Math.min(1,val/vmax));g+=`<path d="${arc(cx,cy,r-14,r,a0,a0+sw*f)}" fill="${color}"/>`}
 return g+svgT(cx,cy-16,val!=null?txt:'—',30,'#ffffff',true,'middle')}
const wrapTxt=(t,n)=>{const o=[];let cur='';t.split(' ').forEach(w=>{if((cur+' '+w).trim().length>n){o.push(cur);cur=w}else cur=(cur+' '+w).trim()});if(cur)o.push(cur);return o};
function reportSvg(c){const W=760,n=Math.max(1,c.discos.length),H=84+n*330+(c.volumes.length?230:0)+120;
 let s=`<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"><rect width="${W}" height="${H}" fill="#141414"/>`;
 s+=svgT(28,22,'Antares Archeo · Verificação leve do disco',20,'#ffffff',true)+svgT(28,52,'Gerenciador de arquivos · '+c.quando+(c.elevado?'':' · sem administrador: só o status geral foi lido'),12,'#8f98b3');
 let y=90;
 c.discos.forEach(d=>{const col=SCOL[d.status];
  s+=svgT(28,y,d.nome,18,'#ffffff',true)+svgT(28,y+26,`${d.tipo} · ${Math.round(d.tamanho/1073741824)} GB · saúde informada pelo Windows: ${d.saude}`,12,'#8f98b3');
  s+=`<rect x="${W-168}" y="${y-2}" width="140" height="30" rx="15" fill="${col}2a" stroke="${col}" stroke-width="1.5"/>`+svgT(W-98,y+5,STXT[d.status],14,col,true,'middle');
  const L=d.life,T=d.temp,cy=y+150;
  const lc=(L??0)>=50?'#22c55e':(L??0)>=20?'#f59e0b':'#ef4444',tc=(T??0)<50?'#22c55e':(T??0)<60?'#f59e0b':'#ef4444';
  s+=gaugeSvg(130,cy,L,100,lc,L+'%')+gaugeSvg(360,cy,T,80,tc,T+' °C');
  if(L!=null)s+=svgT(130,cy+62,'Vida útil restante',13,'#c8cde0',false,'middle');
  else s+=svgT(130,cy+62,'Vida útil não informada',13,'#c8cde0',false,'middle')+svgT(130,cy+80,d.tipo==='HDD'?'HDDs não informam':'este disco não informa',11,'#8f98b3',false,'middle');
  s+=svgT(360,cy+62,T!=null?'Temperatura':'Temperatura não informada',13,'#c8cde0',false,'middle');
  const nf=v=>v!=null?String(Math.round(v)):'—';
  const lin=[['Horas ligado',d.horas!=null?Number(d.horas).toLocaleString('pt-BR')+' h (~'+Math.round(d.horas/24)+' dias)':'—'],['Erros de leitura',nf(d.errosLeitura)],['Erros de escrita',nf(d.errosEscrita)],['Não corrigidos',nf(d.naoCorrigidos)]];
  lin.forEach((p,k)=>{s+=svgT(500,y+84+k*34,p[0],12,'#8f98b3')+svgT(500,y+100+k*34,p[1],15,'#ffffff',true)});
  y+=330});
 if(c.volumes.length){s+=svgT(28,y-6,'Espaço nos volumes',16,'#ffffff',true);
  c.volumes.slice(0,4).forEach((v,k)=>{const cx=100+k*175,cy=y+100,col=v.pct>=95?'#ef4444':v.pct>=90?'#f59e0b':'#38bdf8',f=Math.min(0.9999,v.usado/Math.max(1,v.tamanho));
   s+=`<path d="${arc(cx,cy,44,64,-Math.PI/2,Math.PI*1.5)}" fill="#2a2a2a"/><path d="${arc(cx,cy,44,64,-Math.PI/2,-Math.PI/2+Math.PI*2*f)}" fill="${col}"/>`;
   s+=svgT(cx,cy-14,v.pct+'%',22,'#ffffff',true,'middle')+svgT(cx,cy+10,'usado',11,'#8f98b3',false,'middle')+svgT(cx,cy+76,`${v.letra} (${v.sistema})`,13,'#c8cde0',true,'middle')+svgT(cx,cy+94,`${Math.round(v.usado/1073741824)} de ${Math.round(v.tamanho/1073741824)} GB${v.sujo?' · sujo':''}`,11,'#8f98b3',false,'middle')});
  y+=230}
 const vl=wrapTxt('RESULTADO: '+c.veredito,80);vl.forEach((t,k)=>{s+=svgT(28,y-4+k*20,t,14,SCOL[c.nivel],true)});
 c.notas.slice(0,2).forEach((t,k)=>{s+=svgT(28,y-4+vl.length*20+6+k*18,'• '+t,12,'#f59e0b')});
 return{svg:s+'</svg>',W,H}}
function svgToPng(svg,W,H,sc){return new Promise((ok,err)=>{const img=new Image();img.onload=()=>{const cv=document.createElement('canvas');cv.width=W*sc;cv.height=H*sc;const x=cv.getContext('2d');x.fillStyle='#141414';x.fillRect(0,0,cv.width,cv.height);x.drawImage(img,0,0,cv.width,cv.height);cv.toBlob(b=>b?ok(b):err(new Error('sem imagem')),'image/png')};img.onerror=()=>err(new Error('não consegui gerar a imagem'));img.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(svg)})}
function reportModal(c){const r=reportSvg(c);const m=document.createElement('div');m.className='modal';m.style.zIndex=85;m.tabIndex=-1;
 m.innerHTML=`<div class="dlg" style="width:min(840px,96vw)"><div style="overflow:auto;max-height:70vh;border-radius:8px">${r.svg}</div><div class="row"><button id="rpDl">${IC('down')} Baixar imagem</button><span class="mut" style="font-size:12px">Baixa como PNG</span><span class="grow"></span><button class="primary" id="rpX">Fechar</button></div></div>`;
 document.body.appendChild(m);m.focus();
 const sair=async()=>{if(await ask({title:'Tem certeza que quer sair?',body:'As informações deste relatório serão perdidas: ele não pode ser reaberto, só fazendo a verificação de novo.\n\nSe quiser guardar, volte e use “Baixar imagem”.',ok:'Sim, sair',cancelText:'Voltar'}))m.remove()};
 m.addEventListener('mousedown',e=>{if(e.target===m)sair()});
 m.addEventListener('keydown',e=>{if(e.key==='Escape'){e.stopPropagation();sair()}});
 m.querySelector('#rpX').onclick=sair;
 m.querySelector('#rpDl').onclick=async()=>{try{const b=await svgToPng(r.svg,r.W,r.H,2);const a=document.createElement('a');a.href=URL.createObjectURL(b);const d=new Date(),p=n=>String(n).padStart(2,'0');a.download=`AntaresArcheo_saude_${d.getFullYear()}${p(d.getMonth()+1)}${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}.png`;document.body.appendChild(a);a.click();a.remove();toast('Imagem baixada.')}catch(e){toast(e.message,1)}}}

/* --- verificacao leve --- */
function busyModal(titulo,texto){const m=document.createElement('div');m.className='modal';m.style.zIndex=85;m.innerHTML=`<div class="dlg"><h3>${esc(titulo)}</h3><div class="mut">${esc(texto)}</div><div class="prog"><div style="width:100%;opacity:.5"></div></div></div>`;document.body.appendChild(m);return{close:()=>m.remove()}}
async function runQuick(){try{await api('/api/hq/start',{})}catch(e){return toast(e.message,1)}
 const m=busyModal('Verificação leve do disco','Lendo o relatório de saúde… (o Windows pode pedir permissão de administrador)');
 for(let i=0;i<120;i++){await new Promise(r=>setTimeout(r,1500));let s;try{s=await api('/api/hq/status')}catch(e){continue}
  if(s.state==='done'||s.state==='error'){m.close();return s.cards?reportModal(s.cards):note('Verificação leve do disco',s.text||'Sem resultado.')}}
 m.close();toast('A verificação demorou demais.',1)}

/* --- verificacao pesada --- */
let HHM=null,HHT=null;
function showHeavy(){if(HHM)HHM.remove();const m=document.createElement('div');m.className='modal';m.style.zIndex=85;HHM=m;
 m.innerHTML=`<div class="dlg"><h3>Verificação pesada do disco</h3><div id="hhS" class="mut">Aguardando a permissão do Windows…</div><div class="prog"><div id="hhB" style="width:3%"></div></div><pre class="dbody" id="hhX" style="max-height:240px"></pre><div class="row"><span class="grow"></span><button id="hhHide">Esconder (continua em segundo plano)</button><button id="hhCancel" class="danger">Cancelar verificação</button><button id="hhClose" class="primary" style="display:none">Fechar</button></div></div>`;
 document.body.appendChild(m);m.querySelector('#hhHide').onclick=()=>{m.remove();HHM=null};
 m.querySelector('#hhClose').onclick=()=>{m.remove();HHM=null};
 m.querySelector('#hhCancel').onclick=async()=>{if(await ask({title:'Cancelar a verificação?',body:'Ela será interrompida. Nada foi alterado no disco.',ok:'Cancelar verificação',danger:true}))try{await api('/api/hh/cancel',{})}catch(e){}};
 hhPoll()}
async function hhPoll(){clearTimeout(HHT);let s;try{s=await api('/api/hh/status')}catch(e){HHT=setTimeout(hhPoll,3000);return}
 const chip=$('#hhChip'),fim=['done','cancelled','denied','error'].includes(s.state);
 if(HHM){const q=x=>HHM.querySelector(x);
  q('#hhS').textContent=s.state==='asking'?'Aguardando a permissão do Windows…':s.state==='running'?`${s.phase==='leitura'?'Teste de leitura de':'Verificando'} ${s.drive} · ${s.progress||0}% · ${Math.round((Date.now()/1000-s.started)/60)} min`:(s.text||'');
  q('#hhB').style.width=Math.max(3,s.progress||0)+'%';q('#hhX').textContent=s.tail||'';
  if(fim){q('#hhCancel').style.display='none';q('#hhHide').style.display='none';q('#hhClose').style.display=''}}
 if(fim){chip.style.display='none';if(!HHM&&s.state!=='idle')note('Verificação pesada do disco',s.text||'Terminou.');return}
 chip.style.display=s.state==='idle'?'none':'';chip.innerHTML=`${IC('scan')} Verificando ${s.drive} ${s.progress||0}%`;
 HHT=setTimeout(hhPoll,2000)}
$('#hhChip').onclick=()=>showHeavy();
function loadRecent(){const r=JSON.parse(localStorage.recent||'[]');$('#recent').innerHTML=r.map(x=>`<option value="${esc(x)}">`).join('')}
loadRecent();
S.flt=Object.assign({hide_files:[],hide_dirs:[],warn:[],only:[]},JSON.parse(localStorage.flt||'{}'));
if(Object.values(S.flt).some(a=>a.length))api('/api/filters',S.flt).catch(()=>{});
$('#bBrowse').onclick=()=>pickFolder({title:'Escolher pasta para analisar',start:$('#path').value,ok:'Analisar esta pasta',onPick:p=>{$('#path').value=p;startScan()}});
$('#bScan').onclick=startScan;$('#path').onkeydown=e=>{if(e.key==='Enter')startScan()};
$('#bCancel').onclick=()=>api('/api/cancel',{});
$('#bRescan').onclick=()=>{const r=S.status&&S.status.root;if(!r)return toast('Analise uma pasta primeiro.',1);$('#path').value=r;startScan()};
function modeTxt(st){if(!st.threads)return '';const k={hdd:'HDD detectado',ssd:'SSD',rede:'unidade de rede'}[st.kind];return st.threads+(st.threads>1?' leituras em paralelo':' leitura por vez')+(k?' ('+k+')':'')+(st.light?' · modo leve':'')}
$('#bQuit').onclick=async()=>{if(await ask({title:'Encerrar o programa?',ok:'Encerrar'})){try{await api('/api/quit',{})}catch(e){}document.body.innerHTML='<div style="padding:40px">Programa encerrado. Pode fechar esta aba.</div>'}};
async function startScan(){const p=$('#path').value.trim();if(!p)return toast('Digite ou escolha uma pasta.',1);
 try{await api('/api/scan',{path:p,light:LIGHT.on});const r=JSON.parse(localStorage.recent||'[]').filter(x=>x!==p);r.unshift(p);localStorage.recent=JSON.stringify(r.slice(0,10));loadRecent();S.dups=S.sim=S.types=S.f.rows=null;poll()}catch(e){toast(e.message,1)}}
async function poll(){clearTimeout(S.pt);let st;try{st=await api('/api/status')}catch(e){return}S.status=st;renderProgress(st);
 if(st.scanning)S.pt=setTimeout(poll,400);else if(st.root&&S.loaded!==st.scan_id){S.loaded=st.scan_id;S.sel.clear();S.tab='folder';await navigate(st.root)}}
function renderProgress(st){const p=$('#prog');$('#bCancel').style.display=st.scanning?'':'none';$('#bScan').disabled=st.scanning;
 if(!st.scanning){p.style.display='none';return}p.style.display='';
 p.innerHTML=`<b>Analisando…</b> ${st.files.toLocaleString('pt-BR')} arquivos · ${st.dirs.toLocaleString('pt-BR')} pastas · ${fmt(st.bytes)} · ${Math.round(st.elapsed)}s ${st.threads?`· <span class="mut">${modeTxt(st)}</span> `:''}${st.errors?`· <span class="mut">${st.errors} itens sem acesso</span>`:''}<div class="prog" style="margin:8px 0"><div style="width:100%;opacity:.5"></div></div><div class="path">${esc(trunc(st.current,160))}</div>`}
async function navigate(path){try{S.data=await api('/api/tree?path='+encodeURIComponent(path));S.cur=path;S.root=S.status&&S.status.root;S.sel.clear();S.dups=S.sim=S.types=null;S.f.rows=null;{const z=S.data.size;S.f.min=z>5*2**30?100:z>500*2**20?10:z>50*2**20?1:0}render()}catch(e){toast(e.message,1)}}

/* ---------- picker de pastas (usado para analisar e para mover) ---------- */
function pickFolder({title,start,ok,onPick,}){
 const m=document.createElement('div');m.className='modal';
 m.innerHTML=`<div class="dlg"><h3>${esc(title)}</h3><div class="row"><button id="pkUp">${IC('up')} Subir</button><input id="pkPath" class="grow"><button id="pkGo">Ir</button></div><div class="chips" id="pkDr"></div><div class="pklist" id="pkList"></div><div class="row"><span class="grow mut" style="font-size:12px">Dica: digite também caminhos de rede, como \\\\servidor\\pasta</span><button id="pkCancel">Cancelar</button><button class="primary" id="pkOk">${esc(ok)}</button></div></div>`;
 document.body.appendChild(m);let cur='',parent=null;const q=s=>m.querySelector(s);
 async function go(p){try{const r=await api('/api/browse?path='+encodeURIComponent(p||''));cur=r.path;parent=r.parent;q('#pkPath').value=cur;
  q('#pkDr').innerHTML=r.drives.map(d=>`<button data-p="${esc(d.path)}" ${d.ok===false?'disabled title="Indisponível: esta unidade não respondeu agora"':''}>${esc(d.path)} <span class="mut">${esc(d.label)}${d.unc?' · '+esc(d.unc):''}${d.ok===false?' · indisponível':''}</span></button>`).join('');
  q('#pkList').innerHTML=r.dirs.length?r.dirs.map(d=>`<div data-d="${esc(d)}">${IC('folder')} ${esc(d)}</div>`).join(''):`<div class="mut">${cur?'(sem subpastas)':'Escolha uma unidade acima'}</div>`;q('#pkOk').disabled=!cur}catch(e){toast(e.message,1)}}
 q('#pkDr').onclick=e=>{const b=e.target.closest('button');if(b)go(b.dataset.p)};
 q('#pkList').onclick=e=>{const d=e.target.closest('[data-d]');if(d)go(cur.replace(/[\\\/]+$/,'')+'\\'+d.dataset.d)};
 q('#pkUp').onclick=()=>go(parent||'');q('#pkGo').onclick=()=>go(q('#pkPath').value);q('#pkPath').onkeydown=e=>{if(e.key==='Enter')go(q('#pkPath').value)};
 q('#pkCancel').onclick=()=>m.remove();q('#pkOk').onclick=()=>{const p=cur;m.remove();onPick(p)};
 go(start||'')}

/* ---------- render ---------- */
function render(){const d=S.data;if(!d)return;const st=S.status||{};const disk=st.disk;
 let h='<div class="panel"><div class="row"><button id="bUp" class="iconbtn" title="Subir um nível"'+(d.crumbs.length>1?'':' disabled')+'>'+IC('up')+'</button><div class="crumbs grow">'+d.crumbs.map((c,i)=>`<a data-nav="${esc(c.path)}">${esc(i===0?c.name:c.name)}</a>`).join(' <span class="mut">›</span> ')+'</div>'+
 `<div><b>${fmt(d.size)}</b> <span class="mut">· ${d.nfiles.toLocaleString('pt-BR')} arquivos</span></div></div>`;
 if(disk){const pu=disk.used/disk.total*100;h+=`<div class="mut" style="margin-top:8px">Unidade: ${fmt(disk.used)} usados de ${fmt(disk.total)} (${pu.toFixed(0)}%) · livre ${fmt(disk.free)} · esta pasta ocupa ${(d.size/disk.total*100).toFixed(1).replace('.',',')}% da unidade</div><div class="diskbar"><div style="width:${pu}%;background:${gradCss()}"></div></div>`}
 h+='</div><div class="tabs">'+[['folder',IC('folder')+' Pasta atual'],['files',IC('file')+' Maiores arquivos'],['types',IC('palette')+' Por tipo'],['dups',IC('copy')+' Duplicados'],['sim',IC('abc')+' Nomes parecidos'],['flt',IC('shield')+' Filtros']].map(([k,n])=>`<button data-tab="${k}" class="${S.tab===k?'on':''}">${n}</button>`).join('')+'<span class="grow"></span><button id="bSelAll">'+IC('checksq')+' Selecionar tudo</button></div><div id="view"></div>';
 $('#main').innerHTML=h;$('#bSelAll').onclick=()=>selAll(true);$('#bUp').onclick=()=>{if(d.crumbs.length>1)navigate(d.crumbs[d.crumbs.length-2].path)};
 ({folder:viewFolder,files:viewFiles,types:viewTypes,dups:viewDups,sim:viewSim,flt:viewFlt})[S.tab]();updSel()}
$('#main').addEventListener('click',async e=>{
 const n=e.target.closest('[data-nav]');if(n)return navigate(n.dataset.nav);
 const t=e.target.closest('[data-tab]');if(t){(async()=>{await fltFlush();S.tab=t.dataset.tab;S.sel.clear();render()})();return}
 const a=e.target.closest('[data-act]');if(a){const p=a.dataset.p;try{if(a.dataset.act==='reveal')await api('/api/reveal',{path:p});else if(a.dataset.act==='open')await api('/api/reveal',{path:p,open:true});else if(a.dataset.act==='mark')markExtras(+a.dataset.g);else if(a.dataset.act==='selgrp')selGroup(a.dataset.src,+a.dataset.g)}catch(er){toast(er.message,1)}return}
 const th=e.target.closest('th[data-k]');if(th){const k=th.dataset.k;S.sort=S.sort.k===k?{k,d:-S.sort.d}:{k,d:k==='name'?1:-1};render()}});
function selAll(on){let fora=0;
 document.querySelectorAll('#view input.ck').forEach(c=>{if(c.disabled||c.dataset.w){if(on)fora++;return}if(on)S.sel.set(c.dataset.p,{size:+c.dataset.s,w:''});else S.sel.delete(c.dataset.p)});
 if(fora)toast(`${fora} item(ns) do Windows, de programas ou dados do sistema ficaram de fora da seleção, de propósito.`);updSel()}
$('#main').addEventListener('change',e=>{const ca=e.target.closest('input.ckall');if(ca)return selAll(ca.checked);const c=e.target.closest('input.ck');if(!c)return;if(c.checked){S.sel.set(c.dataset.p,{size:+c.dataset.s,w:c.dataset.w||''});if(c.dataset.w)toast(c.dataset.wt+' ('+(c.dataset.w==='windows'?'Windows':'programas/dados do sistema')+'). Cuidado ao manusear.',1)}else S.sel.delete(c.dataset.p);updSel()});
const FMODES=[['hide_files','eyeoff','Esconder arquivos','Não mostrar arquivos destes tipos. Eles somem das listas e das pastas.'],
['hide_dirs','ban','Esconder pastas','Não mostrar pastas que contenham estes tipos, em qualquer nível. Assim você nem vê as pastas que têm coisa sua dentro e não corre o risco de mexer nelas sem querer.'],
['warn','warn','Só avisar','A pasta continua aparecendo, mas com o aviso "contém .clip" para você saber o que tem lá dentro.'],
['only','target','Mostrar só estes','Só aparecem arquivos destes tipos e as pastas que têm algum deles dentro.']];
const FCAT=[['Planilhas e dados',['.csv','.xlsx','.xls','.ods','.tsv','.json','.xml']],
['Documentos',['.docx','.doc','.pdf','.txt','.odt','.rtf','.pptx','.md']],
['Arte e design',['.clip','.psd','.kra','.xcf','.ai','.blend','.sai','.fig']],
['Imagens',['.png','.jpg','.jpeg','.gif','.webp','.tiff','.heic','.raw']],
['Código',['.py','.js','.ts','.sql','.ipynb','.cpp','.cs','.java','.html']],
['Bancos de dados e backups',['.db','.sqlite','.mdb','.accdb','.bak']],
['Projetos de vídeo e áudio',['.prproj','.aep','.drp','.als','.flp']],
['Vídeos e músicas',['.mp4','.mkv','.mov','.avi','.mp3','.wav','.flac']],
['Senhas e chaves',['.kdbx','.pem','.key','.pfx','.ppk']]];
S.flt=Object.assign({hide_files:[],hide_dirs:[],warn:[],only:[]},JSON.parse(localStorage.flt||'{}'));
S.fm='hide_files';
const fltBanner=d=>{let h='';if(d.has&&d.has.length)h+=`<div class="fbanner">${IC('warn')} <b>Esta pasta contém arquivos que você marcou:</b> ${d.has.map(x=>`${esc(x.ext)} (${x.n})`).join(', ')}. Cuidado ao manusear.</div>`;if(d.hidden_n)h+=`<div class="fnote">${IC('eyeoff')} ${d.hidden_n} item(ns) escondido(s) pelos seus filtros (aba Filtros).</div>`;return h};
const hasBadge=h=>h&&h.length?`<span class="wb hasb" title="Contém: ${esc(h.map(x=>x.ext+' ('+x.n+')').join(', '))}">${IC('warn')} contém ${esc(h.slice(0,3).map(x=>x.ext+(x.n>1?' ×'+x.n:'')).join(' '))}${h.length>3?' …':''}</span>`:'';
const mkBadge=m=>m?`<span class="wb hasb" title="Tipo que você marcou nos Filtros">${IC('warn')} marcado ${esc(m)}</span>`:'';
/* o que muda na tela muda na hora; o servidor recebe o aviso um instante depois (nada trava ao clicar) */
let fltT=null;
function fltChanged(){localStorage.flt=JSON.stringify(S.flt);S.fdirty=true;if($('#fchips'))fltPaint();clearTimeout(fltT);fltT=setTimeout(fltFlush,500)}
async function fltFlush(){clearTimeout(fltT);if(!S.fdirty)return;S.fdirty=false;
 try{await api('/api/filters',S.flt);S.dups=S.sim=S.types=S.f.rows=null;S.sel.clear();if(S.cur)S.data=await api('/api/tree?path='+encodeURIComponent(S.cur))}catch(e){toast(e.message,1)}}
function fltToggle(e,on){const a=S.flt[S.fm];const i=a.indexOf(e);if(on===undefined)on=i<0;if(on&&i<0)a.push(e);if(!on&&i>=0)a.splice(i,1);fltChanged()}
function fltAddTxt(txt){const a=S.flt[S.fm];String(txt).split(/[\s,;]+/).forEach(x=>{x=x.trim().toLowerCase().replace(/\*/g,'');if(!x||x==='.')return;if(x[0]!=='.')x='.'+x;if(!a.includes(x))a.push(x)});fltChanged()}
function fltPaint(){const cur=S.flt[S.fm];
 $('#fchips').innerHTML=cur.length?cur.map(e=>`<span class="fchip">${esc(e)}<button data-fdel="${esc(e)}" title="Tirar">${IC('x',12)}</button></span>`).join(''):'<span class="mut">nenhum tipo escolhido</span>';
 $('#fchips').querySelectorAll('[data-fdel]').forEach(b=>b.onclick=()=>fltToggle(b.dataset.fdel,false));
 document.querySelectorAll('.ftog').forEach(b=>b.classList.toggle('on',cur.includes(b.dataset.ft)));
 document.querySelectorAll('.fmode').forEach(b=>{b.classList.toggle('on',b.dataset.fm===S.fm);b.querySelector('.fcount').textContent=S.flt[b.dataset.fm].length});
 const mm=FMODES.find(x=>x[0]===S.fm);$('#fdesc').textContent=mm[3]}
function viewFlt(){const v=$('#view');
 v.innerHTML=`<div class="panel"><div class="fnote" style="margin:0 0 12px">Estes filtros só mudam o que <b>aparece</b>: o programa nunca altera seus arquivos. Valem em todas as abas e ficam salvos neste computador. Escolha primeiro o que fazer, depois clique nos tipos que quiser (ou digite o seu).</div>
 <div class="fmodes">${FMODES.map(([k,ic,t])=>`<button class="fmode" data-fm="${k}">${IC(ic,18)}<span>${t}</span><b class="fcount">0</b></button>`).join('')}</div>
 <div class="mut" id="fdesc" style="margin:8px 0 12px"></div>
 <div class="fsel"><b>Tipos escolhidos nesta regra</b><div class="fchips" id="fchips"></div></div>
 <div class="row" style="margin:6px 0 16px"><b>Não achou o seu tipo? Digite:</b><input id="fin" placeholder="ex.: .clip  ou  clip, rar, dwg (vários, separados por vírgula)" style="width:430px"><button id="fadd">Adicionar</button></div>
 <div class="fcat">${FCAT.map(([g,ex],gi)=>`<div class="fcrow"><div class="fcname">${g}<div><span class="flink" data-fall="${gi}">marcar todos</span><span class="flink" data-fnone="${gi}">limpar</span></div></div><div class="fcx">${ex.map(e=>`<button class="ftog" data-ft="${e}">${e}</button>`).join('')}</div></div>`).join('')}</div>
 <button data-fclr="1">Limpar todos os filtros</button></div>`;
 v.querySelectorAll('[data-fm]').forEach(b=>b.onclick=()=>{S.fm=b.dataset.fm;fltPaint()});
 v.querySelectorAll('.ftog').forEach(b=>b.onclick=()=>fltToggle(b.dataset.ft));
 v.querySelectorAll('[data-fall]').forEach(b=>b.onclick=()=>{const a=S.flt[S.fm];FCAT[+b.dataset.fall][1].forEach(e=>{if(!a.includes(e))a.push(e)});fltChanged()});
 v.querySelectorAll('[data-fnone]').forEach(b=>b.onclick=()=>{const ex=FCAT[+b.dataset.fnone][1];S.flt[S.fm]=S.flt[S.fm].filter(e=>!ex.includes(e));fltChanged()});
 $('#fadd').onclick=()=>{fltAddTxt($('#fin').value);$('#fin').value=''};$('#fin').onkeydown=e=>{if(e.key==='Enter'){fltAddTxt(e.target.value);e.target.value=''}};
 v.querySelector('[data-fclr]').onclick=()=>{S.flt={hide_files:[],hide_dirs:[],warn:[],only:[]};fltChanged()};
 fltPaint()}
const WLBL={windows:'WINDOWS',programa:'PROGRAMAS',dados:'DADOS DE APPS'};
const wBadge=w=>w?`<span class="wb ${w.n}" title="${esc(w.t+': '+w.d)}">${IC('shield')} ${WLBL[w.n]}</span>`:'';
const winBanner=w=>w?`<div class="winbanner">${IC('shield')} <b>Você está ${w.n==='windows'?'numa área do WINDOWS':w.n==='programa'?'numa pasta de PROGRAMAS INSTALADOS':'numa pasta de DADOS DE PROGRAMAS'}:</b> ${esc(w.t)}. ${esc(w.d)}<br>Isto é do Windows: <b>cuidado ao manusear</b>. Confira bem o que for fazer, depois, direto no Windows.</div>`:'';
const ck=(p,s,w)=>`<input type="checkbox" class="ck" data-p="${esc(p)}" data-s="${s}" data-w="${w?w.n:''}" data-wt="${w?esc(w.t):''}" ${w&&w.n==='windows'?'disabled title="Item do Windows: não pode ser selecionado"':''} ${S.sel.has(p)?'checked':''}>`;
const acts=p=>`<button class="ic" data-act="reveal" data-p="${esc(p)}" title="Mostrar no Explorer">${IC('folderopen')}</button> <button class="ic" data-act="open" data-p="${esc(p)}" title="Abrir">${IC('ext')}</button>`;

/* ---------- barra de selecao / mover / lixeira ---------- */
function updSel(){
 const vis=new Set([...document.querySelectorAll('input.ck')].map(c=>c.dataset.p));for(const k of [...S.sel.keys()])if(!vis.has(k))S.sel.delete(k);
 document.querySelectorAll('input.ck').forEach(c=>c.checked=S.sel.has(c.dataset.p));const b=$('#selbar');if(!S.sel.size){b.style.display='none';return}
 let tot=0,nw=0;S.sel.forEach(v=>{tot+=v.size;if(v.w)nw++});b.style.display='flex';
 b.innerHTML=`<b>${S.sel.size}</b> selecionado(s) · ${fmt(tot)}${nw?`<span class="warnsel">${IC('warn')} ${nw} item(ns) de programas ou dados do sistema: cuidado ao manusear</span>`:''}<span class="grow"></span><button id="sOpen" class="primary">${IC('folderopen')} Mostrar selecionados no Explorer</button><button id="sCopy">${IC('clip')} Copiar caminhos</button><button id="sClear">Limpar seleção</button>`;
 $('#sClear').onclick=()=>{S.sel.clear();updSel()};$('#sOpen').onclick=doOpenSel;$('#sCopy').onclick=doCopySel}
async function doOpenSel(){const paths=[...S.sel.keys()];const dirs=new Set(paths.map(p=>p.replace(/[\\\/][^\\\/]*$/,'')));
 if(dirs.size>6&&!await ask({title:`Abrir ${dirs.size} janelas do Explorer?`,body:`Os itens estão em ${dirs.size} pastas diferentes; vou abrir uma janela por pasta, com os itens já selecionados.`,ok:'Abrir'}))return;
 try{await api('/api/reveal_many',{paths})}catch(e){note('Não foi possível abrir',e.message)}}
async function doCopySel(){const t=[...S.sel.keys()].join('\r\n');
 try{await navigator.clipboard.writeText(t);toast(S.sel.size+' caminho(s) copiado(s).')}catch(e){note('Caminhos selecionados',t)}}
function selGroup(src,gi){const g=((src==='dups'?S.dups:S.sim)||{}).groups[gi];if(!g)return;const all=g.files.filter(f=>!f.win).every(f=>S.sel.has(f.path));
 let fora=0;g.files.forEach(f=>{if(f.win){fora++;return}if(all)S.sel.delete(f.path);else S.sel.set(f.path,{size:f.size||g.size||0,w:''})});if(fora)toast(`${fora} item(ns) do Windows ou de programas ficaram de fora, de propósito.`);updSel()}

/* ---------- graficos ---------- */
const tip=$('#tip');
document.addEventListener('mousemove',e=>{if(tip.style.display==='block'){tip.style.left=Math.min(e.clientX+14,innerWidth-390)+'px';tip.style.top=(e.clientY+14)+'px'}});
function chartItems(maxN){const d=S.data;const ch=d.children.filter(c=>c.size>0);const tot=ch.reduce((a,c)=>a+c.size,0)||1;let its;
 if(ch.length<=maxN)its=ch.map(c=>({...c,label:c.name}));else{its=ch.slice(0,maxN-1).map(c=>({...c,label:c.name}));const rest=ch.slice(maxN-1);its.push({label:`Outros (${rest.length} itens)`,size:rest.reduce((a,c)=>a+c.size,0),nfiles:rest.reduce((a,c)=>a+c.nfiles,0),other:1})}
 its.forEach((it,i)=>it.color=it.other?'#5b6480':colorAt(i,its.length-(its[its.length-1].other?1:0)));return{its,tot}}
function bindItems(el,its,tot,click){el.querySelectorAll('[data-i]').forEach(x=>{const it=its[+x.dataset.i];
 x.onmouseenter=()=>{tip.innerHTML=`<b>${esc(it.label)}</b><br>${fmt(it.size)} · ${(it.size/tot*100).toFixed(1).replace('.',',')}%${it.nfiles!=null&&it.isdir!==false?`<br>${it.nfiles.toLocaleString('pt-BR')} arquivos`:''}${it.path?'<br><span class="mut">'+esc(it.path)+'</span>':''}${it.win?`<br><b style="color:#fca5a5">${IC('shield')} ${WLBL[it.win.n]}: ${esc(it.win.t)}</b><br><span class="mut">${esc(it.win.d)}</span>`:''}`;tip.style.display='block';if(el._hover)el._hover(it)};
 x.onmouseleave=()=>{tip.style.display='none';if(el._hover)el._hover(null)};
 x.onclick=()=>{if(it.other)return;if(it.isdir)navigate(it.path);else api('/api/reveal',{path:it.path}).catch(e=>toast(e.message,1))}})}
const polar=(cx,cy,r,a)=>[cx+r*Math.cos(a),cy+r*Math.sin(a)];
function arc(cx,cy,r0,r1,a0,a1){if(a1-a0>=Math.PI*2-1e-4)a1=a0+Math.PI*2-1e-4;const L=a1-a0>Math.PI?1:0;const[x0,y0]=polar(cx,cy,r1,a0),[x1,y1]=polar(cx,cy,r1,a1),[x2,y2]=polar(cx,cy,r0,a1),[x3,y3]=polar(cx,cy,r0,a0);return`M${x0} ${y0}A${r1} ${r1} 0 ${L} 1 ${x1} ${y1}L${x2} ${y2}A${r0} ${r0} 0 ${L} 0 ${x3} ${y3}Z`}
function drawChart(el,its,tot,type,title){
 if(!its.length){el.innerHTML='<div class="mut">Nada para mostrar aqui.</div>';return}
 const pc=v=>(v/tot*100).toFixed(1).replace('.',',')+'%';
 if(type==='donut'){let a=-Math.PI/2,s='<svg viewBox="0 0 320 320" class="donut">';
  its.forEach((it,i)=>{const ang=it.size/tot*Math.PI*2;s+=`<path class="seg" data-i="${i}" fill="${it.color}" d="${arc(160,160,92,148,a,a+ang)}"/>`;const p=it.size/tot*100;if(p>=4){const[tx,ty]=polar(160,160,120,a+ang/2);s+=`<text class="seglbl" x="${tx}" y="${ty}">${p.toFixed(p<10?1:0).replace('.',',')}%</text>`}a+=ang});
  s+=`<text class="cpct" id="cp" x="160" y="165"></text><text class="csub" id="cs" x="160" y="190"></text></svg>`;
  el.innerHTML=`<div class="charts">${s}<div class="legend">${its.map((it,i)=>`<div class="lg" data-i="${i}"><span class="sw" style="background:${it.color}"></span><span class="t">${it.win?IC('shield')+' ':''}${esc(it.label)}</span><span class="mut">${fmt(it.size)}</span><b style="width:54px;text-align:right">${pc(it.size)}</b></div>`).join('')}</div></div>`;
  const cp=el.querySelector('#cp'),cs=el.querySelector('#cs');const def=()=>{cp.textContent='100%';cs.textContent=fmt(tot)};def();
  el._hover=it=>{if(!it)return def();cp.textContent=pc(it.size);cs.textContent=trunc(it.label,26)+' · '+fmt(it.size)}}
 else if(type==='hbar'){const mx=its[0].size;el.innerHTML='<div class="hb">'+its.map((it,i)=>`<div class="lab" data-i="${i}" title="${esc(it.label)}">${it.win?IC('shield')+' ':''}${esc(it.label)}</div><div class="tr"><div class="fill" data-i="${i}" style="width:${Math.max(it.size/mx*100,.6)}%;background:${it.color}"></div></div><div><b>${fmt(it.size)}</b> <span class="mut">${pc(it.size)}</span></div>`).join('')+'</div>'}
 else if(type==='vbar'){const mx=Math.max(...its.map(i=>i.size));el.innerHTML='<div class="vb">'+its.map((it,i)=>`<div class="col"><div class="v"><b>${fmt(it.size)}</b><br><span class="mut">${pc(it.size)}</span></div><div class="bar" data-i="${i}" style="height:${Math.max(it.size/mx*80,1)}%;background:${it.color}"></div><div class="l" title="${esc(it.label)}">${esc(trunc(it.label,14))}</div></div>`).join('')+'</div>'}
 else{const W=el.clientWidth||900,H=420;const arr=its.map((it,i)=>({it,i,v:it.size,a:0}));const rects=squarify(arr,0,0,W,H);
  el.innerHTML='<div class="tm">'+rects.map(r=>`<div data-i="${r.it.i}" style="left:${r.x}px;top:${r.y}px;width:${r.w}px;height:${r.h}px;background:${r.it.it.color}">${r.w>70&&r.h>34?`<b>${esc(trunc(r.it.it.label,Math.floor(r.w/7)))}</b><br>${fmt(r.it.it.size)} · ${pc(r.it.it.size)}`:''}</div>`).join('')+'</div>'}
 bindItems(el,its,tot)}
function worst(row,s){const sum=row.reduce((a,b)=>a+b.a,0),mx=Math.max(...row.map(r=>r.a)),mn=Math.min(...row.map(r=>r.a));return Math.max(s*s*mx/(sum*sum),sum*sum/(s*s*mn))}
function squarify(items,x,y,w,h){const out=[];let rest=items.slice();const tv=rest.reduce((a,b)=>a+b.v,0);rest.forEach(i=>i.a=i.v*w*h/tv);
 while(rest.length){const s=Math.min(w,h);let row=[rest[0]],w0=worst(row,s),i=1;while(i<rest.length){const r2=row.concat(rest[i]);const w2=worst(r2,s);if(w2<=w0){row=r2;w0=w2;i++}else break}
  rest=rest.slice(row.length);const sum=row.reduce((a,b)=>a+b.a,0);
  if(w>=h){const rw=sum/h;let yy=y;row.forEach(it=>{const ih=it.a/rw;out.push({it,x,y:yy,w:rw,h:ih});yy+=ih});x+=rw;w-=rw}
  else{const rh=sum/w;let xx=x;row.forEach(it=>{const iw=it.a/rh;out.push({it,x:xx,y,w:iw,h:rh});xx+=iw});y+=rh;h-=rh}}
 return out}
function chartPicker(){return`<div class="row" style="margin-bottom:12px">`+[['donut',IC('donut')+' Rosca'],['hbar',IC('hbar')+' Barras horizontais'],['vbar',IC('vbar')+' Barras verticais'],['tm',IC('tm')+' Treemap']].map(([k,n])=>`<button data-ch="${k}" class="${S.chart===k?'primary':''}">${n}</button>`).join('')+`<span class="grow"></span><span class="mut">Clique num item do gráfico para entrar na pasta / mostrar o arquivo</span></div>`}
function wireChartPicker(redraw){document.querySelectorAll('[data-ch]').forEach(b=>b.onclick=()=>{S.chart=b.dataset.ch;localStorage.chart=S.chart;render()})}

/* ---------- aba: pasta atual ---------- */
function viewFolder(){const d=S.data;const v=$('#view');
 v.innerHTML=`${winBanner(d.win)}${fltBanner(d)}<div class="panel">${chartPicker()}<div id="chart"></div></div><div class="panel"><div class="row" style="margin-bottom:8px"><b>Conteúdo de ${esc(d.name)}</b><span class="mut">${d.total_children>d.children.length?`(mostrando os ${d.children.length} maiores de ${d.total_children})`:''}</span></div><div style="overflow:auto"><table id="tb"></table></div></div>`;
 wireChartPicker();const{its,tot}=chartItems(S.chart==='vbar'?10:S.chart==='tm'?40:S.chart==='hbar'?15:12);drawChart($('#chart'),its,tot,S.chart);
 const k=S.sort.k,dir=S.sort.d;const rows=d.children.slice().sort((a,b)=>{const x=k==='name'?a.name.toLowerCase():a[k],y=k==='name'?b.name.toLowerCase():b[k];return(x>y?1:x<y?-1:0)*dir});
 const mx=d.children.reduce((a,c)=>Math.max(a,c.size),1);const th=(k2,l)=>`<th data-k="${k2}">${l}${S.sort.k===k2?(S.sort.d>0?' '+IC('caretup',12):' '+IC('caretdn',12)):''}</th>`;
 $('#tb').innerHTML=`<tr><th><input type="checkbox" class="ckall" title="Selecionar todos"></th>${th('name','Nome')}${th('size','Tamanho')}${th('size','% da pasta')}${th('nfiles','Arquivos')}${th('mtime','Modificado')}<th></th></tr>`+
 rows.slice(0,1000).map((c,i)=>`<tr><td>${ck(c.path,c.size,c.win)}</td><td><span class="nm ${c.isdir?'d':''}" ${c.isdir?`data-nav="${esc(c.path)}"`:''}>${c.isdir?IC('folder'):IC('file')} ${esc(c.name)}</span>${wBadge(c.win)}${hasBadge(c.has)}${mkBadge(c.mk)}<div class="minibar" style="width:${Math.max(c.size/mx*100,.5)}%;background:${colorAt(Math.min(i,40),41)}"></div></td><td class="n"><b>${fmt(c.size)}</b></td><td class="n">${d.size?(c.size/d.size*100).toFixed(1).replace('.',','):0}%</td><td class="n">${c.isdir?c.nfiles.toLocaleString('pt-BR'):''}</td><td class="n">${fdate(c.mtime)}</td><td class="n">${acts(c.path)}</td></tr>`).join('')}

/* ---------- aba: maiores arquivos ---------- */
const CAT_LIST=['','Vídeos','Imagens','Áudio','Documentos','Compactados','Imagens de disco / Instaladores','Programas e bibliotecas','Código e dados de dev','Bancos de dados e backups','Outros'];
async function loadFiles(){const f=S.f;const q=new URLSearchParams({path:S.cur,min_mb:f.min,q:f.q,ext:f.ext,older:f.older,cat:f.cat,limit:300});
 try{const r=await api('/api/files?'+q);f.rows=r.rows;f.info=r}catch(e){toast(e.message,1)}render()}
function viewFiles(){const f=S.f;const v=$('#view');
 v.innerHTML=`<div class="panel"><div class="row"><label>Mín. (MB) <input id="fMin" type="number" min="0" style="width:90px" value="${f.min}"></label><label>Nome contém <input id="fQ" value="${esc(f.q)}" style="width:150px"></label><label>Extensões <input id="fExt" placeholder="mp4,zip" value="${esc(f.ext)}" style="width:110px"></label><label>Mais antigos que (dias) <input id="fOld" type="number" style="width:80px" value="${f.older}"></label><label>Tipo <select id="fCat">${CAT_LIST.map(c=>`<option value="${esc(c)}" ${c===f.cat?'selected':''}>${c||'Todos'}</option>`).join('')}</select></label><button class="primary" id="fGo">Filtrar</button></div></div>`+
 `<div class="panel" id="fRes"></div>`;
 $('#fGo').onclick=()=>{f.min=$('#fMin').value;f.q=$('#fQ').value;f.ext=$('#fExt').value;f.older=$('#fOld').value;f.cat=$('#fCat').value;loadFiles()};
 if(f.rows===null){loadFiles();$('#fRes').innerHTML='<span class="mut">Carregando…</span>';return}
 const its=f.rows.slice(0,15).map((r,i,a)=>({label:r.name,size:r.size,path:r.path,win:r.win,isdir:false,color:colorAt(i,Math.min(a.length,15))}));
 $('#fRes').innerHTML=`<div class="row" style="margin-bottom:10px"><b>${(f.info?f.info.count:f.rows.length).toLocaleString('pt-BR')} arquivos</b><span class="mut">somando ${fmt(f.info?f.info.total_size:0)} · mostrando os ${f.rows.length} maiores</span></div>`+
 (its.length?`<div class="row" style="margin-bottom:10px"><button data-ch="hbar" class="${S.chart!=='vbar'&&S.chart!=='donut'?'primary':''}">Barras horizontais</button><button data-ch="vbar" class="${S.chart==='vbar'?'primary':''}">Barras verticais</button><button data-ch="donut" class="${S.chart==='donut'?'primary':''}">Rosca</button></div><div id="fch" style="margin-bottom:14px"></div>`:'')+
 `<div style="overflow:auto"><table><tr><th><input type="checkbox" class="ckall" title="Selecionar todos"></th><th>Arquivo</th><th>Tamanho</th><th>Modificado</th><th></th></tr>`+f.rows.map(r=>`<tr><td>${ck(r.path,r.size,r.win)}</td><td>${IC('file')} ${esc(r.name)}${wBadge(r.win)}${mkBadge(r.mk)}<div class="path">${esc(r.folder)}</div></td><td class="n"><b>${fmt(r.size)}</b></td><td class="n">${fdate(r.mtime)}</td><td class="n">${acts(r.path)}</td></tr>`).join('')+'</table></div>';
 if(its.length){wireChartPicker();const t=its.reduce((a,b)=>a+b.size,0);drawChart($('#fch'),its,t,S.chart==='tm'?'hbar':S.chart)}}

/* ---------- aba: por tipo ---------- */
async function viewTypes(){const v=$('#view');if(!S.types){v.innerHTML='<div class="panel mut">Calculando…</div>';try{S.types=await api('/api/types?path='+encodeURIComponent(S.cur))}catch(e){return toast(e.message,1)}}
 const t=S.types;const its=t.cats.filter(c=>c.size>0).map((c,i,a)=>({label:c.cat,size:c.size,nfiles:c.count,color:colorAt(i,a.length),isdir:null,cat:c.cat}));
 v.innerHTML=`<div class="panel">${chartPicker()}<div id="chart"></div></div><div class="panel"><table><tr><th>Tipo</th><th>Tamanho</th><th>Arquivos</th><th>Extensões principais</th><th></th></tr>`+
 t.cats.map(c=>`<tr><td><b>${esc(c.cat)}</b></td><td class="n"><b>${fmt(c.size)}</b></td><td class="n">${c.count.toLocaleString('pt-BR')}</td><td class="mut">${c.top.map(e=>`${esc(e.ext)} (${fmt(e.size)})`).join(' · ')}</td><td class="n"><button data-cat="${esc(c.cat)}">Ver arquivos ${IC('right')}</button></td></tr>`).join('')+'</table></div>';
 wireChartPicker();const tot=its.reduce((a,b)=>a+b.size,0)||1;drawChart($('#chart'),its,tot,S.chart);
 const ch=$('#chart');ch.querySelectorAll('[data-i]').forEach(x=>x.onclick=()=>{const c=its[+x.dataset.i].cat;openCat(c)});
 v.querySelectorAll('[data-cat]').forEach(b=>b.onclick=()=>openCat(b.dataset.cat))}
function openCat(c){S.f.cat=c;S.f.rows=null;S.tab='files';render()}

/* ---------- aba: duplicados ---------- */
let dupT=null;
function viewDups(){const v=$('#view');
 v.innerHTML=`<div class="panel"><div class="row"><b>Arquivos idênticos (mesmo conteúdo)</b><label>Ignorar menores que (MB) <input id="dMin" type="number" min="0" step="0.5" value="1" style="width:80px"></label><button class="primary" id="dGo">Procurar duplicados nesta pasta</button></div><div class="mut" style="margin-top:6px">Compara tamanho, depois o começo e por fim o conteúdo completo. Em pastas de rede pode demorar. Em cada grupo, “Marcar extras” seleciona todas as cópias menos a mais antiga.</div><div id="dProg" style="margin-top:10px"></div></div><div id="dRes"></div>`;
 $('#dGo').onclick=async()=>{try{await api('/api/dups',{path:S.cur,min_mb:$('#dMin').value});S.dups=null;pollDups()}catch(e){toast(e.message,1)}};
 if(S.dups)showDups();else pollDups(true)}
async function pollDups(quiet){clearTimeout(dupT);let st;try{st=await api('/api/dups/status')}catch(e){return}if(S.tab!=='dups')return;const p=$('#dProg');if(!p)return;
 if(st.running){p.innerHTML=`<div>${esc(st.phase)}… ${st.total>1?Math.min(100,Math.round(st.done/st.total*100))+'%':''}</div><div class="prog" style="margin-top:6px"><div style="width:${st.total>1?Math.min(100,st.done/st.total*100):5}%"></div></div>`;dupT=setTimeout(pollDups,600)}
 else if(st.error){p.innerHTML='<span style="color:#f43f5e">Erro: '+esc(st.error)+'</span>'}
 else if(st.result&&st.scope===S.cur){S.dups=st.result;p.innerHTML='';showDups()}else if(!quiet)p.innerHTML=''}
function showDups(){const r=S.dups,el=$('#dRes');if(!el)return;if(!r.groups.length){el.innerHTML='<div class="panel">'+IC('check')+' Nenhum duplicado encontrado.</div>';return}
 el.innerHTML=`<div class="panel"><b>${r.total_groups.toLocaleString('pt-BR')} grupos</b> · espaço desperdiçado: <b>${fmt(r.wasted)}</b></div>`+r.groups.map((g,gi)=>`<div class="grp"><div class="gh"><b>${g.files.length} cópias</b><span>${fmt(g.size)} cada</span><span class="mut">desperdício: ${fmt(g.size*(g.files.length-1))}</span><span class="grow"></span><button data-act="selgrp" data-src="dups" data-g="${gi}">Selecionar grupo</button><button data-act="mark" data-g="${gi}">Marcar extras</button></div><table>${g.files.map(f=>`<tr><td style="width:30px">${ck(f.path,g.size,f.win)}</td><td><span class="path" style="color:var(--tx)">${esc(f.path)}</span>${wBadge(f.win)}${mkBadge(f.mk)}</td><td class="n mut">${fdate(f.mtime)}</td><td class="n">${acts(f.path)}</td></tr>`).join('')}</table></div>`).join('')}
function markExtras(gi){const g=(S.dups||{}).groups[gi];if(!g)return;let fora=0;g.files.forEach((f,i)=>{if(f.win){fora++;S.sel.delete(f.path);return}if(i>0)S.sel.set(f.path,{size:g.size,w:''});else S.sel.delete(f.path)});if(fora)toast(`${fora} item(ns) do Windows ou de programas ficaram de fora, de propósito.`);updSel()}

/* ---------- aba: nomes parecidos ---------- */
async function viewSim(){const v=$('#view');
 v.innerHTML=`<div class="panel"><div class="row"><b>Arquivos com nome parecido</b><label>Grupos com total ≥ (MB) <input id="sMinMB" type="number" min="0" value="5" style="width:80px"></label><button class="primary" id="sGo">Buscar</button></div><div class="mut" style="margin-top:6px">Ignora números, “cópia”, “final”, “(1)”, “v2”, etc. Ex.: <i>relatorio.docx</i>, <i>relatorio (1).docx</i>, <i>relatorio_final_v2.docx</i> caem no mesmo grupo. Também agrupa séries como IMG_0001, IMG_0002…</div></div><div id="sRes"></div>`;
 $('#sGo').onclick=loadSim;if(S.sim)showSim();else loadSim()}
async function loadSim(){const el=$('#sRes');el.innerHTML='<div class="panel mut">Procurando…</div>';try{S.sim=await api('/api/similar?path='+encodeURIComponent(S.cur)+'&min_mb='+($('#sMinMB').value||0))}catch(e){return toast(e.message,1)}showSim()}
function showSim(){const r=S.sim,el=$('#sRes');if(!el)return;if(!r.groups.length){el.innerHTML='<div class="panel">Nenhum grupo encontrado com esse filtro.</div>';return}
 el.innerHTML=`<div class="panel"><b>${r.total_groups.toLocaleString('pt-BR')} grupos</b> <span class="mut">(mostrando os ${r.groups.length} maiores)</span></div>`+r.groups.map((g,gi)=>`<div class="grp"><div class="gh"><b>“${esc(g.key)}”</b><span>${g.count} arquivos</span><span class="mut">${fmt(g.total)} no total</span><span class="grow"></span><button data-act="selgrp" data-src="sim" data-g="${gi}">Selecionar grupo</button></div><table>${g.files.map(f=>`<tr><td style="width:30px">${ck(f.path,f.size,f.win)}</td><td>${esc(f.name)}${wBadge(f.win)}${mkBadge(f.mk)}<div class="path">${esc(f.path)}</div></td><td class="n"><b>${fmt(f.size)}</b></td><td class="n mut">${fdate(f.mtime)}</td><td class="n">${acts(f.path)}</td></tr>`).join('')}</table></div>`).join('')}

poll();
</script></body></html>
"""

if __name__ == "__main__":
    main()
