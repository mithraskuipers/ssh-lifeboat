#!/usr/bin/env python3
"""SSH Backup Tool: back up and restore an SSH folder across Windows, Linux and macOS.

Runs a small local web UI on 127.0.0.1. Standard library only, except the optional
'cryptography' package which enables password encryption of backups.
"""
import argparse
import base64
import datetime as dt
import getpass
import hashlib
import io
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qs, urlparse

if sys.version_info < (3, 8):
    sys.exit("Python 3.8 or newer is required.")

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    HAVE_CRYPTO = True
except Exception:
    HAVE_CRYPTO = False

BASE = Path(__file__).resolve().parent
STATIC = BASE / "static"
DATA_DIR = Path.home() / ".ssh-backup-tool"
MAGIC = b"SSHBAK2\n"        # AES-256-GCM, scrypt key derivation
MAGIC_V1 = b"SSHBAK1\n"     # legacy Fernet format, still readable
KDF_LOG_N = 17              # scrypt cost 2^17 (about 128 MB of memory)
KDF_LOG_N_RANGE = (14, 18)
MIN_PASSWORD = 10
MAX_BODY = 64 * 1024 * 1024
MAX_FILE = 5 * 1024 * 1024
MAX_UNPACKED = 200 * 1024 * 1024
SECRET_KINDS = {"private_key", "config", "authorized_keys", "other"}
MERGEABLE = {"known_hosts", "authorized_keys"}
IS_WIN = os.name == "nt"
LOOPBACK = ("127.0.0.1", "::1", "localhost")
LOGIN_MAX_FAILS = 5         # failed access-code attempts per client address
LOGIN_LOCK_SECONDS = 60
COOKIE = "sshbak_session"

LOGIN_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SSH Backup - Sign in</title>
<link rel="stylesheet" href="/static/style.css"></head>
<body><main style="max-width:460px;margin:12vh auto 0">
<h2>SSH Backup</h2>
<p class="lead">Enter the access code shown in the terminal where the tool was started.</p>
<div class="field"><label for="code">Access code</label>
<div class="row"><input id="code" type="password" autocomplete="off" autofocus>
<button id="go" class="btn primary" type="button">Sign in</button></div></div>
<p id="msg" class="msg" role="status"></p>
<script>
const code = document.getElementById("code"), msg = document.getElementById("msg");
async function login() {
  msg.className = "msg"; msg.textContent = "";
  try {
    const r = await fetch("/login", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({code: code.value})});
    if (r.ok) return location.reload();
    msg.className = "msg err";
    msg.textContent = (await r.json()).error || "Sign in failed.";
  } catch (e) { msg.className = "msg err"; msg.textContent = "Could not reach the server."; }
}
document.getElementById("go").addEventListener("click", login);
code.addEventListener("keydown", (e) => { if (e.key === "Enter") login(); });
</script></main></body></html>
"""

# Paths in ssh config that point into another machine's .ssh folder.
FOREIGN = re.compile(
    r'(?:[A-Za-z]:[\\/]+Users[\\/]+[^\\/"\r\n]+|/home/[^/"\r\n]+|/Users/[^/"\r\n]+|/root)[\\/]+\.ssh[\\/]+',
    re.I,
)
PATH_KEYS = re.compile(
    r'^(\s*(?:IdentityFile|CertificateFile|UserKnownHostsFile|GlobalKnownHostsFile|Include)(?:\s*=\s*|\s+))(.*)$',
    re.I,
)
SUSPECT = re.compile(r'[A-Za-z]:[\\/]|\.exe\b|/usr/|/opt/|/mnt/|/home/|/Users/|/etc/', re.I)


def make_passphrase(count):
    """Random words from wordlist.txt (the 2048-word BIP39 English list, MIT licensed)."""
    words = (BASE / "wordlist.txt").read_text(encoding="utf-8").split()
    if len(words) != 2048:
        raise ApiError("wordlist.txt is missing or damaged.", 500)
    count = max(5, min(12, count))
    return "-".join(secrets.choice(words) for _ in range(count)), count


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class NeedPassword(Exception):
    pass


# ---------------------------------------------------------------- file helpers

def is_text(data):
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def normalize(data):
    """Strip UTF-8 BOM and convert CRLF to LF for text files, so they work on every OS."""
    if not is_text(data):
        return data
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.replace(b"\r\n", b"\n")


def openssh_encrypted(data):
    try:
        text = data.decode("utf-8", "ignore")
        body = "".join(l.strip() for l in text.splitlines() if l.strip() and not l.startswith("-----"))
        raw = base64.b64decode(body + "=" * (-len(body) % 4))
        if not raw.startswith(b"openssh-key-v1\x00"):
            return None
        n = int.from_bytes(raw[15:19], "big")
        return raw[19:19 + n] != b"none"
    except Exception:
        return None


def classify(rel, data):
    """Return (kind, passphrase_protected_or_None)."""
    name = rel.rsplit("/", 1)[-1]
    head = data[:4096]
    if b"PuTTY-User-Key-File" in head:
        return "private_key", b"Encryption: none" not in head
    if b"PRIVATE KEY-----" in head:
        if b"BEGIN OPENSSH PRIVATE KEY" in head:
            return "private_key", openssh_encrypted(data)
        return "private_key", (b"ENCRYPTED" in head)
    if rel == "config" or rel.startswith("config.d/") or name.endswith(".conf"):
        return "config", None
    if name.startswith("known_hosts"):
        return "known_hosts", None
    if name == "authorized_keys":
        return "authorized_keys", None
    if name.endswith(".pub"):
        return "public_key", None
    return "other", None


def resolve_dir(value):
    value = (value or "").strip()
    if not value:
        return Path.home() / ".ssh"
    return Path(os.path.expandvars(os.path.expanduser(value)))


def safe_rel(rel):
    pp = PurePosixPath(rel)
    if (not rel or pp.is_absolute() or ".." in pp.parts or "\\" in rel
            or re.match(r"^[A-Za-z]:", rel) or not pp.parts):
        raise ApiError("Unsafe path in request: %r" % rel)
    return pp


def safe_join(root, rel):
    pp = safe_rel(rel)
    return root.joinpath(*pp.parts)


def inside(root, path):
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def ensure_dir(d):
    if d.is_dir():
        return
    ensure_dir(d.parent)
    d.mkdir()
    if not IS_WIN:
        os.chmod(d, 0o700)


def write_atomic(dest, data):
    ensure_dir(dest.parent)
    tmp = dest.with_name(dest.name + ".tmp-sshbak")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(str(tmp), str(dest))


def lock_windows(path, warnings):
    """OpenSSH on Windows refuses private keys readable by other users."""
    user = os.environ.get("USERNAME", "")
    domain = os.environ.get("USERDOMAIN", "")
    who = "%s\\%s" % (domain, user) if domain else user
    try:
        r = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", who + ":F", "SYSTEM:F"],
            capture_output=True, text=True, timeout=20, creationflags=0x08000000,
        )
        if r.returncode:
            warnings.append("Could not restrict permissions on %s: %s" % (path.name, r.stderr.strip()[:200]))
    except Exception as exc:
        warnings.append("Could not restrict permissions on %s: %s" % (path.name, exc))


def apply_perms(path, kind, warnings):
    if IS_WIN:
        if kind in SECRET_KINDS:
            lock_windows(path, warnings)
        return
    os.chmod(path, 0o600 if kind in SECRET_KINDS else 0o644)


def merge_lines(existing, incoming):
    cur = existing.decode("utf-8", "ignore").replace("\r\n", "\n").split("\n")
    seen = {l.strip() for l in cur if l.strip()}
    out = [l for l in cur if l != ""]
    for line in incoming.decode("utf-8", "ignore").split("\n"):
        if line.strip() and line.strip() not in seen:
            seen.add(line.strip())
            out.append(line)
    return ("\n".join(out) + "\n").encode("utf-8")


# ------------------------------------------------------------- config analysis

def analyze_config(text, fix):
    """Rewrite paths that point into another machine's .ssh folder to ~/.ssh/.

    Returns (text, changed_line_count, warnings). Warnings list lines that still
    look machine specific and need a manual look.
    """
    lines = text.split("\n")
    changed = 0
    out = []
    for line in lines:
        m = PATH_KEYS.match(line)
        if m and FOREIGN.search(m.group(2)):
            key, val = m.groups()
            new = FOREIGN.sub("~/.ssh/", val).replace("\\", "/")
            changed += 1
            line = key + new if fix else line
        out.append(line)
    result = "\n".join(out)
    warnings = []
    for i, line in enumerate(out, 1):
        s = line.strip()
        if s and not s.startswith("#") and SUSPECT.search(s):
            warnings.append("line %d: %s" % (i, s[:120]))
    return (result if fix else text), changed, warnings


# ------------------------------------------------------------------- archives

def _derive(password, salt, log_n):
    return Scrypt(salt=salt, length=32, n=2 ** log_n, r=8, p=1).derive(password.encode("utf-8"))


def seal(data, password):
    """Encrypt with AES-256-GCM. The header (magic, cost, salt) is authenticated too."""
    if not password:
        return data
    if not HAVE_CRYPTO:
        raise ApiError("Encryption needs the 'cryptography' package. Start the tool with start.sh or start.bat to install it.")
    if len(password) < MIN_PASSWORD:
        raise ApiError("Use a password of at least %d characters." % MIN_PASSWORD)
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + bytes([KDF_LOG_N]) + salt
    key = _derive(password, salt, KDF_LOG_N)
    return header + nonce + AESGCM(key).encrypt(nonce, data, header)


def unseal(blob, password):
    if blob.startswith(MAGIC) or blob.startswith(MAGIC_V1):
        if not password:
            raise NeedPassword()
        if not HAVE_CRYPTO:
            raise ApiError("This backup is encrypted but the 'cryptography' package is missing. Start the tool with start.sh or start.bat.")
    if blob.startswith(MAGIC):
        hl = len(MAGIC) + 1 + 16
        if len(blob) < hl + 12 + 16:
            raise ApiError("The backup file is damaged.")
        log_n = blob[len(MAGIC)]
        if not KDF_LOG_N_RANGE[0] <= log_n <= KDF_LOG_N_RANGE[1]:
            raise ApiError("The backup file is damaged.")
        header, salt, nonce = blob[:hl], blob[len(MAGIC) + 1:hl], blob[hl:hl + 12]
        try:
            return AESGCM(_derive(password, salt, log_n)).decrypt(nonce, blob[hl + 12:], header)
        except InvalidTag:
            raise ApiError("Wrong password, or the backup file is damaged.")
    if blob.startswith(MAGIC_V1):
        salt, token = blob[len(MAGIC_V1):len(MAGIC_V1) + 16], blob[len(MAGIC_V1) + 16:]
        key = base64.urlsafe_b64encode(Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(password.encode("utf-8")))
        try:
            return Fernet(key).decrypt(token)
        except InvalidToken:
            raise ApiError("Wrong password, or the backup file is damaged.")
    if blob[:2] == b"PK":
        return blob
    raise ApiError("This is not an SSH backup file.")


def open_backup(blob, password):
    raw = unseal(blob, password)
    try:
        z = zipfile.ZipFile(io.BytesIO(raw))
        manifest = json.loads(z.read("manifest.json"))
    except Exception:
        raise ApiError("The backup file is damaged or has an unknown format.")
    if manifest.get("tool") != "ssh-backup-tool":
        raise ApiError("This is not an SSH backup file.")
    if sum(i.file_size for i in z.infolist()) > MAX_UNPACKED:
        raise ApiError("The backup is unreasonably large.")
    for f in manifest["files"]:
        safe_rel(f["path"])
    return z, manifest


def scan_dir(root):
    if not root.is_dir():
        raise ApiError("Folder not found: %s" % root, 404)
    items = []
    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames.sort()
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            try:
                st = p.stat()
                if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE or fn.endswith((".sock", ".lock")):
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            rel = p.relative_to(root).as_posix()
            kind, enc = classify(rel, data)
            items.append({"path": rel, "size": st.st_size, "kind": kind, "passphrase": enc})
    return items


def build_backup(root, rels, password):
    if not rels:
        raise ApiError("Select at least one file.")
    files = []
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in rels:
            p = safe_join(root, rel)
            if not p.is_file():
                raise ApiError("File not found: %s" % rel, 404)
            raw = p.read_bytes()
            kind, enc = classify(rel, raw)
            data = normalize(raw)
            z.writestr("files/" + rel, data)
            files.append({"path": rel, "size": len(data), "kind": kind, "passphrase": enc,
                          "sha256": hashlib.sha256(data).hexdigest()})
        manifest = {
            "tool": "ssh-backup-tool", "version": 1,
            "created": dt.datetime.now().isoformat(timespec="seconds"),
            "source_os": platform.system(), "source_user": getpass.getuser(),
            "source_host": socket.gethostname(), "files": files,
        }
        z.writestr("manifest.json", json.dumps(manifest, indent=2))
    return seal(buf.getvalue(), password), manifest


def inspect_backup(blob, password, target):
    try:
        z, manifest = open_backup(blob, password)
    except NeedPassword:
        return {"needs_password": True}
    items = []
    for f in manifest["files"]:
        rel = f["path"]
        data = normalize(z.read("files/" + rel))
        dest = safe_join(target, rel)
        mergeable = f["kind"] in MERGEABLE
        if not dest.is_file():
            status, actions, default = "new", ["restore", "skip"], "restore"
        else:
            try:
                same = normalize(dest.read_bytes()) == data
            except OSError:
                same = False
            if same:
                status, actions, default = "identical", ["skip", "overwrite"], "skip"
            else:
                status = "differs"
                actions = ["skip", "overwrite"] + (["merge"] if mergeable else [])
                default = "merge" if mergeable else "skip"
        item = {"path": rel, "size": len(data), "kind": f["kind"], "passphrase": f.get("passphrase"),
                "status": status, "actions": actions, "default": default}
        if f["kind"] == "config" and is_text(data):
            _, changed, warns = analyze_config(data.decode("utf-8"), True)
            item["path_fixes"], item["path_warnings"] = changed, len(warns)
        items.append(item)
    return {"needs_password": False, "files": items,
            "source": {k: manifest.get(k) for k in ("created", "source_os", "source_user", "source_host")}}


def restore_backup(blob, password, target, plan, fix_paths):
    try:
        z, manifest = open_backup(blob, password)
    except NeedPassword:
        raise ApiError("A password is required.")
    ensure_dir(target)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    safety = DATA_DIR / "safety" / stamp
    safety_used = False
    results, warnings = [], []
    for f in manifest["files"]:
        rel, kind = f["path"], f["kind"]
        action = plan.get(rel, "skip")
        if action == "skip":
            results.append({"path": rel, "result": "skipped"})
            continue
        dest = safe_join(target, rel)
        if not inside(target, dest.parent):
            raise ApiError("Refusing to write outside the target folder: %s" % rel)
        data = normalize(z.read("files/" + rel))
        exists = dest.is_file()
        if exists:
            keep = safety.joinpath(*safe_rel(rel).parts)
            ensure_dir(DATA_DIR)
            ensure_dir(keep.parent)
            shutil.copy2(str(dest), str(keep))
            safety_used = True
            if action == "merge" and kind in MERGEABLE:
                data = merge_lines(dest.read_bytes(), data)
        if kind == "config" and is_text(data):
            text, changed, warns = analyze_config(data.decode("utf-8"), fix_paths)
            data = text.encode("utf-8")
            warnings.extend("%s, %s" % (rel, w) for w in warns)
        write_atomic(dest, data)
        apply_perms(dest, kind, warnings)
        done = "merged" if (exists and action == "merge" and kind in MERGEABLE) else ("overwritten" if exists else "restored")
        results.append({"path": rel, "result": done})
    return {"results": results, "warnings": warnings, "safety_dir": str(safety) if safety_used else None,
            "target": str(target)}


# ----------------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = "SSHBackupTool"
    token = ""
    port = 0
    access_code = None      # set in network mode: clients must sign in with it
    tls = False
    sessions = set()
    fails = {}              # client address -> (count, locked_until)
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def _is_local(self):
        return self.client_address[0] in LOOPBACK or self.client_address[0].startswith("::ffff:127.")

    def _session_ok(self):
        if not self.access_code or self._is_local():
            return True
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE and value in self.sessions:
                return True
        return False

    def _deny(self):
        if not self._session_ok():
            return self._json({"error": "Session expired. Reload the page and sign in."}, 401)
        self._json({"error": "Not authorized."}, 403)

    def _dir(self, value):
        """Resolve a folder. Remote clients are confined to the server user's home folder."""
        root = resolve_dir(value)
        if not self._is_local() and not inside(Path.home(), root):
            raise ApiError("Remote access is limited to folders inside %s." % Path.home(), 403)
        return root

    def _login(self, req):
        ip = self.client_address[0]
        now = time.time()
        with self.lock:
            count, until = self.fails.get(ip, (0, 0))
            if until > now:
                raise ApiError("Too many attempts. Try again in %d seconds." % (until - now + 1), 429)
            ok = secrets.compare_digest(str(req.get("code") or "").encode("utf-8"), self.access_code.encode("utf-8"))
            if not ok:
                count += 1
                self.fails[ip] = (0, now + LOGIN_LOCK_SECONDS) if count >= LOGIN_MAX_FAILS else (count, 0)
                raise ApiError("Wrong access code.", 403)
            self.fails.pop(ip, None)
            sid = secrets.token_urlsafe(32)
            self.sessions.add(sid)
        cookie = "%s=%s; HttpOnly; SameSite=Strict; Path=/" % (COOKIE, sid)
        if self.tls:
            cookie += "; Secure"
        self._send(200, b'{"ok": true}', "application/json", {"Set-Cookie": cookie})

    def _send(self, status, body, ctype, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, status=200):
        self._send(status, json.dumps(obj).encode("utf-8"), "application/json")

    def _host_ok(self):
        if self.access_code:    # network mode: the sign-in protects against DNS rebinding
            return True
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].lower()
        return host in ("127.0.0.1", "localhost")

    def _authorized(self):
        return self._session_ok() and secrets.compare_digest(self.headers.get("X-Token", ""), self.token)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ApiError("File is too large.", 413)
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            raise ApiError("Invalid request.")

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, b"Forbidden", "text/plain")
        url = urlparse(self.path)
        try:
            if url.path == "/":
                if not self._session_ok():
                    return self._send(200, LOGIN_PAGE.encode("utf-8"), "text/html; charset=utf-8")
                html = (STATIC / "index.html").read_text(encoding="utf-8").replace("__TOKEN__", self.token)
                return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            if url.path in ("/static/app.js", "/static/style.css"):
                ctype = "text/javascript" if url.path.endswith(".js") else "text/css"
                return self._send(200, (STATIC / url.path.rsplit("/", 1)[1]).read_bytes(), ctype + "; charset=utf-8")
            if not self._authorized():
                return self._deny()
            if url.path == "/api/info":
                return self._json({
                    "os": platform.system(), "user": getpass.getuser(), "host": socket.gethostname(),
                    "default_dir": str(Path.home() / ".ssh"), "encryption": HAVE_CRYPTO,
                    "safety_dir": str(DATA_DIR / "safety"),
                    "local": self._is_local(), "network": bool(self.access_code),
                })
            if url.path == "/api/passphrase":
                try:
                    count = int(parse_qs(url.query).get("words", ["7"])[0])
                except ValueError:
                    count = 7
                phrase, count = make_passphrase(count)
                return self._json({"passphrase": phrase, "words": count, "bits": count * 11})
            if url.path == "/api/scan":
                root = self._dir(parse_qs(url.query).get("dir", [""])[0])
                return self._json({"dir": str(root), "files": scan_dir(root)})
            self._json({"error": "Not found."}, 404)
        except ApiError as exc:
            self._json({"error": str(exc)}, exc.status)
        except Exception as exc:
            self._json({"error": "Unexpected error: %s" % exc}, 500)

    def do_POST(self):
        if not self._host_ok():
            return self._send(403, b"Forbidden", "text/plain")
        try:
            path = urlparse(self.path).path
            if path == "/login" and self.access_code:
                return self._login(self._body())
            if not self._authorized():
                return self._deny()
            req = self._body()
            if path == "/api/backup":
                root = self._dir(req.get("dir"))
                blob, manifest = build_backup(root, req.get("files") or [], req.get("password") or "")
                name = "ssh-backup-%s-%s.sshbak" % (
                    re.sub(r"[^A-Za-z0-9_.-]", "", socket.gethostname()) or "host",
                    dt.datetime.now().strftime("%Y%m%d-%H%M%S"))
                return self._send(200, blob, "application/octet-stream", {"X-Filename": name})
            if path in ("/api/inspect", "/api/restore"):
                blob = base64.b64decode(req.get("data") or "")
                target = self._dir(req.get("dir"))
                password = req.get("password") or ""
                if path == "/api/inspect":
                    return self._json(inspect_backup(blob, password, target))
                return self._json(restore_backup(blob, password, target, req.get("plan") or {}, bool(req.get("fix_paths"))))
            if path == "/api/shutdown":
                if not self._is_local():
                    raise ApiError("Only the computer running the tool can stop it.", 403)
                self._json({"ok": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            self._json({"error": "Not found."}, 404)
        except ApiError as exc:
            self._json({"error": str(exc)}, exc.status)
        except Exception as exc:
            self._json({"error": "Unexpected error: %s" % exc}, 500)


def lan_address():
    """Best guess at this computer's address on the local network."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))   # UDP connect sends nothing, it only picks a route
        return s.getsockname()[0]
    except OSError:
        return socket.gethostname()
    finally:
        s.close()


def can_open_browser():
    """False in SSH sessions and on headless Linux, where webbrowser would start a
    text browser (lynx, w3m) inside the terminal and print errors such as 'Bad HTML'."""
    if any(os.environ.get(v) for v in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")):
        return False
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    return True


def main():
    ap = argparse.ArgumentParser(description="SSH Backup Tool")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--network", action="store_true",
                    help="make the page reachable from other computers (same as --host 0.0.0.0)")
    ap.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    ap.add_argument("--code", help="access code for network mode (default: a random one is generated)")
    ap.add_argument("--cert", help="TLS certificate file (PEM) to serve over HTTPS")
    ap.add_argument("--key", help="TLS private key file (PEM) for --cert")
    args = ap.parse_args()

    host = "0.0.0.0" if args.network else args.host
    networked = host not in LOOPBACK
    if bool(args.cert) != bool(args.key):
        sys.exit("--cert and --key must be used together.")
    if args.code and len(args.code) < 8:
        sys.exit("The access code must be at least 8 characters.")

    server = None
    for port in range(args.port, args.port + 20):
        try:
            server = ThreadingHTTPServer((host, port), Handler)
            break
        except OSError:
            continue
    if server is None:
        sys.exit("No free port found near %d." % args.port)

    if args.cert:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(args.cert, args.key)
        except (OSError, ssl.SSLError) as exc:
            server.server_close()
            sys.exit("Could not load the TLS certificate: %s" % exc)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        Handler.tls = True

    Handler.token = secrets.token_urlsafe(24)
    if networked:
        Handler.access_code = args.code or make_passphrase(4)[0]
    scheme = "https" if Handler.tls else "http"
    port = server.server_address[1]
    url = "%s://127.0.0.1:%d/" % (scheme, port)
    net_host = lan_address() if host in ("0.0.0.0", "::") else host
    net_url = "%s://%s:%d/" % (scheme, net_host, port)

    print("", flush=True)
    print("=" * 64)
    print("  SSH Backup Tool")
    print("  Local URL:    " + url)
    if networked:
        print("  Network URL:  " + net_url)
        print("  Access code:  " + Handler.access_code)
    else:
        print("  Network URL:  off (start with --network to allow other computers)")
    print("=" * 64)
    if networked:
        print("Remote users can only reach folders inside %s." % Path.home())
        if not Handler.tls:
            print("WARNING: this connection is not encrypted. Passwords and backups can be read by anyone on")
            print("the network. Use it only on a network you trust, or add --cert and --key for HTTPS.")
        print("You may need to allow port %d in your firewall." % port)
    print("Press Ctrl+C or use the Quit button in the page to stop.")
    if not HAVE_CRYPTO:
        print("Note: 'cryptography' is not installed, so password encryption is unavailable.")
    sys.stdout.flush()
    if not args.no_browser:
        if can_open_browser():
            threading.Timer(0.6, lambda: webbrowser.open(url)).start()
        else:
            print("No graphical session detected, so no browser was opened. Open one of the URLs above.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
