#!/usr/bin/env python3
"""Small HTTP API in front of ComfyUI (MOSS-Image, Z-Image-Turbo, FLUX.2 klein 4B), used by mcp_comfyui.py. Standard library only.

GET  /status                -> {"comfyui": bool[, "<GPU_EXCLUSIVE_NAME>": bool]}
GET  /generate?prompt=...&width=1024&height=1024&seed=N&auto_start=0  -> image/png
POST /generate  JSON {"prompt", "model" (moss|zimage|klein), "width", "height", "steps", "seed", "negative",
                      "auto_start", "images", "keep_size"}
                model: default moss, or klein when images are given; images/keep_size work with klein only
                steps: 0 or missing = model default (moss 15, zimage 8, klein 4)
                or multipart/form-data (fields + image files as references)  -> image/png
POST /upload    multipart/form-data image files -> {"ids": [...]} (reference image ids)
POST /switch?to=comfyui|<GPU_EXCLUSIVE_NAME>  -> status + "rc"
GET  /files/<name>          generated files saved by mcp_comfyui.py
auto_start=1 starts ComfyUI if it is not running (this stops the GPU-sharing service, if any).

No authentication: bind it to a trusted network only (IMGAPI_HOST) or put it behind a proxy.

Environment (defaults in brackets):
  IMGAPI_HOST, IMGAPI_PORT  bind address [0.0.0.0, 8189]
  COMFY_URL                 ComfyUI base URL [http://127.0.0.1:8188]
  COMFY_GEN                 comfy-gen script [same directory as this file]
  COMFY_CONTROL             script that starts ComfyUI with "start" [~/ComfyUI-ops/comfyui-control]
  COMFY_OUT_DIR, COMFY_IN_DIR  generated files / uploaded references [~/ComfyUI-ops/out, ~/ComfyUI-ops/in]
  GPU_EXCLUSIVE_NAME        name of a service sharing the GPU (status key and /switch target) [none]
  GPU_EXCLUSIVE_UNIT        its systemd --user unit, for status [<name>.service]
  GPU_EXCLUSIVE_CONTROL     script that starts it with "start" (and stops ComfyUI) [none]
  IMGAPI_ALLOW_PRIVATE_URLS 1 = reference image URLs may point to private/loopback addresses [0]
"""
import email.parser
import email.policy
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

__version__ = "1.1.0"
MODELS = ("moss", "zimage", "klein")
GEN_TIMEOUT = 1900

HERE = os.path.dirname(os.path.abspath(__file__))
env = os.environ.get
path = lambda v: os.path.expanduser(v)
COMFY = env("COMFY_URL", "http://127.0.0.1:8188").rstrip("/")
GEN = path(env("COMFY_GEN", os.path.join(HERE, "comfy-gen")))
CTL = path(env("COMFY_CONTROL", "~/ComfyUI-ops/comfyui-control"))
OUT = path(env("COMFY_OUT_DIR", "~/ComfyUI-ops/out"))
IN = path(env("COMFY_IN_DIR", "~/ComfyUI-ops/in"))
EXCL = env("GPU_EXCLUSIVE_NAME", "").strip()
EXCL_UNIT = env("GPU_EXCLUSIVE_UNIT", "").strip() or (f"{EXCL}.service" if EXCL else "")
EXCL_CTL = path(env("GPU_EXCLUSIVE_CONTROL", "").strip()) if env("GPU_EXCLUSIVE_CONTROL", "").strip() else ""
ALLOW_PRIVATE = env("IMGAPI_ALLOW_PRIVATE_URLS", "0").lower() in ("1", "true", "yes", "on")
EXT = {"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp", "image/gif": ".gif", "image/bmp": ".bmp"}
MAX_URL_BYTES = 50 * 2**20
lock = threading.Lock()


def parse_multipart(ctype, body):
    """returns (fields dict, list of (filename, bytes))"""
    msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body)
    fields, files = {}, []
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if part.get_filename():
            files.append((part.get_filename(), part.get_payload(decode=True)))
        elif name:
            fields[name] = part.get_payload(decode=True).decode()
    return fields, files


def save_upload(filename, data):
    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"):
        ext = ".png"
    fid = uuid.uuid4().hex[:16] + ext
    os.makedirs(IN, exist_ok=True)
    with open(os.path.join(IN, fid), "wb") as f:
        f.write(data)
    return fid


def check_url_host(url):
    """Refuse URLs that resolve to private, loopback or link-local addresses unless allowed."""
    if ALLOW_PRIVATE:
        return
    host = urllib.parse.urlparse(url).hostname or ""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError as e:
        raise ValueError(f"cannot resolve {host}: {e}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValueError(f"image URL host {host} is not a public address (set IMGAPI_ALLOW_PRIVATE_URLS=1 to allow)")


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url_host(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_CheckedRedirect)


def resolve_image(ref):
    """upload id or http(s) URL -> local path"""
    ref = str(ref)
    if ref.startswith(("http://", "https://")):
        check_url_host(ref)
        with _opener.open(ref, timeout=60) as r:
            data = r.read(MAX_URL_BYTES)
            ext = EXT.get(r.headers.get_content_type(), os.path.splitext(urllib.parse.urlparse(ref).path)[1])
            return os.path.join(IN, save_upload(ext, data))
    if not re.fullmatch(r"[0-9a-f]{16}\.(png|jpg|jpeg|webp|gif|bmp)", ref):
        raise ValueError(f"bad image id: {ref}")
    p = os.path.join(IN, ref)
    if not os.path.isfile(p):
        raise ValueError(f"unknown image id: {ref}")
    return p


def up():
    try:
        urllib.request.urlopen(COMFY + "/system_stats", timeout=3)
        return True
    except OSError:
        return False


def active(unit):
    try:
        return subprocess.run(["systemctl", "--user", "is-active", "--quiet", unit], timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def status():
    s = {"comfyui": up()}
    if EXCL:
        s[EXCL] = active(EXCL_UNIT)
    return s


class H(BaseHTTPRequestHandler):
    def send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/status":
            return self.send(200, status())
        if u.path.startswith("/files/"):
            f = os.path.join(OUT, os.path.basename(u.path))
            if os.path.isfile(f):
                with open(f, "rb") as fh:
                    return self.send(200, fh.read(), "image/png")
            return self.send(404, {"error": "no such file"})
        if u.path == "/generate":
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            return self.gen(q)
        self.send(404, {"error": "use /generate or /status"})

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/switch":
            to = urllib.parse.parse_qs(u.query).get("to", [""])[0]
            targets = {"comfyui": [CTL, "start"]}
            if EXCL and EXCL_CTL:
                targets[EXCL] = [EXCL_CTL, "start"]
            ctl = targets.get(to)
            if not ctl:
                return self.send(400, {"error": "to=" + "|".join(targets)})
            with lock:
                r = subprocess.run(ctl, capture_output=True, text=True, timeout=1000)
            return self.send(200 if r.returncode == 0 else 500, dict(status(), rc=r.returncode))
        if u.path not in ("/generate", "/upload"):
            return self.send(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length", 0))
        if n > 200 * 2**20:
            return self.send(413, {"error": "too large"})
        body = self.rfile.read(n)
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("multipart/form-data"):
            try:
                fields, files = parse_multipart(ctype, body)
            except Exception:
                return self.send(400, {"error": "bad multipart"})
            ids = [save_upload(fn, data) for fn, data in files]
            if u.path == "/upload":
                return self.send(200, {"ids": ids})
            q = dict(fields)
            q["images"] = ids
        else:
            if u.path == "/upload":
                return self.send(400, {"error": "use multipart/form-data with file fields"})
            try:
                q = json.loads(body or b"{}")
            except ValueError:
                return self.send(400, {"error": "bad json"})
        self.gen(q)

    def gen(self, q):
        t = lambda v: str(v).lower() in ("1", "true", "yes", "on")
        if not q.get("prompt"):
            return self.send(400, {"error": "prompt required"})
        imgs = q.get("images") or []
        if isinstance(imgs, str):
            imgs = [x for x in imgs.split(",") if x]
        model = str(q.get("model") or ("klein" if imgs else "moss"))
        if model not in MODELS:
            return self.send(400, {"error": "model must be one of: " + ", ".join(MODELS)})
        if model != "klein" and (imgs or t(q.get("keep_size", False))):
            return self.send(400, {"error": f"{model} does not support reference images (images/keep_size); use klein"})
        try:
            steps = int(q.get("steps") or 0)
        except ValueError:
            return self.send(400, {"error": "steps must be an integer"})
        if not 0 <= steps <= 50:
            return self.send(400, {"error": "steps must be 1-50 (0 = model default)"})
        if not up():
            if not t(q.get("auto_start", False)):
                hint = f" (stops {EXCL})" if EXCL else ""
                return self.send(503, {"error": f"ComfyUI not running; retry with auto_start=1{hint}"})
            subprocess.run([CTL, "start"], timeout=300)
            if not up():
                return self.send(503, {"error": "ComfyUI failed to start"})
        fd, out = tempfile.mkstemp(suffix=".png")
        os.close(fd)
        try:
            cmd = [GEN, str(q["prompt"]), "-W", str(int(q.get("width", 1536))), "-H", str(int(q.get("height", 1536))),
                   "-o", out, "--comfy-url", COMFY, "--model", model]
            if steps:
                cmd += ["--steps", str(steps)]
            if q.get("seed") not in (None, ""):
                cmd += ["--seed", str(int(q["seed"]))]
            if q.get("negative"):
                cmd += ["--negative", str(q["negative"])]
            if len(imgs) > 10:
                return self.send(400, {"error": "max 10 images"})
            try:
                for ref in imgs:
                    cmd += ["--image", resolve_image(ref)]
            except (ValueError, OSError) as e:
                return self.send(400, {"error": str(e)})
            if t(q.get("keep_size", False)):
                cmd += ["--keep-size"]
            try:
                with lock:
                    r = subprocess.run(cmd, capture_output=True, text=True, timeout=GEN_TIMEOUT)
            except subprocess.TimeoutExpired:
                return self.send(504, {"error": f"generation timed out after {GEN_TIMEOUT}s"})
            if r.returncode != 0:
                return self.send(500, {"error": (r.stderr or r.stdout)[-2000:]})
            with open(out, "rb") as fh:
                data = fh.read()
            self.send(200, data, "image/png", {"X-Gen-Info": r.stderr.strip().splitlines()[-1] if r.stderr else ""})
        finally:
            os.unlink(out)


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(IN, exist_ok=True)
    ThreadingHTTPServer((env("IMGAPI_HOST", "0.0.0.0"), int(env("IMGAPI_PORT", "8189"))), H).serve_forever()
