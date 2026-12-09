#!/usr/bin/env python3
"""
ComfyUI Image MCP Server - image generation (FLUX.2 klein 4B) through a local ComfyUI.

The MCP tools call imgapi.py (a small HTTP API in front of ComfyUI, same directory), which
runs comfy-gen to build and submit the ComfyUI workflow. This server only talks to imgapi.

Author: Jason Cheng (Jason Tools)
Version: 1.0.0
License: MIT
Repository: https://github.com/jasoncheng7115/jasontools-mcp

Environment:
  IMGAPI_URL         imgapi base URL used by this server (default http://127.0.0.1:8189)
  IMGAPI_PUBLIC_URL  imgapi base URL that users can reach, used in download and upload hints
                     (default: IMGAPI_URL)
  COMFY_OUT_DIR      directory shared with imgapi for generated files (default ~/ComfyUI-ops/out)
  MCP_SERVER_NAME    MCP server name (default comfyui-image)
  MCP_HOST, MCP_PORT streamable HTTP bind address (default 0.0.0.0:8190), path /mcp
  GPU_EXCLUSIVE_NAME name of a service that shares the GPU with ComfyUI and is stopped when
                     ComfyUI starts (e.g. an LLM server); empty = none. Must match imgapi.

Changes in 1.0.0:
- First public release. Settings that were hard-coded (imgapi URL, public download URL, bind
  address, server name, output directory, the GPU-sharing service) come from the environment.
"""
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from mcp.server.fastmcp import FastMCP, Image

__version__ = "1.0.0"

API = os.environ.get("IMGAPI_URL", "http://127.0.0.1:8189").rstrip("/")
PUBLIC = os.environ.get("IMGAPI_PUBLIC_URL", "").rstrip("/") or API
OUT = os.path.expanduser(os.environ.get("COMFY_OUT_DIR", "~/ComfyUI-ops/out"))
EXCLUSIVE = os.environ.get("GPU_EXCLUSIVE_NAME", "").strip()

mcp = FastMCP(os.environ.get("MCP_SERVER_NAME", "comfyui-image"),
              host=os.environ.get("MCP_HOST", "0.0.0.0"), port=int(os.environ.get("MCP_PORT", "8190")))


def _call(req, timeout):
    try:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        raise RuntimeError(e.read().decode(errors="replace")[:2000])


def _doc(text):
    """Fill the tool description with this site's settings (tool docs are read at registration)."""
    def wrap(fn):
        fn.__doc__ = text
        return fn
    return wrap


_STOPS = (f"this STOPS {EXCLUSIVE} (they share the GPU); ask the user before using it"
          if EXCLUSIVE else "it may take a while")


@mcp.tool()
@_doc("Check whether ComfyUI (image generation) is running"
      + (f" and whether {EXCLUSIVE} is running. They are mutually exclusive on the GPU." if EXCLUSIVE else "."))
def image_status() -> dict:
    return json.loads(_call(API + "/status", 10).read())


@mcp.tool()
@_doc(f'Switch the GPU between "comfyui" (image generation) and "{EXCLUSIVE}". Only one runs at a time.\n'
      f'to="comfyui" stops {EXCLUSIVE}; to="{EXCLUSIVE}" stops ComfyUI (loading it can take minutes). '
      "Confirm with the user before switching."
      if EXCLUSIVE else
      'Start ComfyUI (to="comfyui"). Confirm with the user before switching.')
def switch_gpu(to: str) -> dict:
    req = urllib.request.Request(API + "/switch?to=" + urllib.parse.quote(to), data=b"", method="POST")
    return json.loads(_call(req, 1100).read())


@mcp.tool()
def list_models() -> list:
    """List available image models. Pass "name" as generate_image(model=...) to choose per call (no global switch needed)."""
    return [
        {"name": "klein", "default": True, "model": "FLUX.2 [klein] 4B distilled", "license": "Apache-2.0", "company_use": True,
         "notes": "4 steps, ~13s at 1.5k; best realism/portraits; English prompts; supports reference images; cannot render Chinese text"},
    ]


@mcp.tool()
@_doc(f"""Generate an image.
    Prompts for klein: English works best (Chinese prompts are understood but less precise) - translate the request to English.
    model: "klein" = FLUX.2 klein 4B (the only model; Apache-2.0, OK for company/commercial use; English prompts work best, cannot render Chinese text).
    aspect: ratio like "1:1", "3:4", "4:3", "2:3", "3:2", "9:16", "16:9", "21:9" (default 1:1).
    size: "1k" (~1MP, fast), "1.5k" (~2.25MP, default), "2k" (~4MP, native max, slower).
    width/height: exact pixels (multiples of 32); overrides aspect/size when both given.
    auto_start=True starts ComfyUI if not running - {_STOPS}.
    images: up to 10 reference images to compose/edit, given as upload ids or http(s) URLs.
      To use local files, first upload them from the shell:
        curl -s -F file=@a.png -F file=@b.png {PUBLIC}/upload   -> {{"ids": ["...png", ...]}}
      Write the prompt in English and refer to each reference by number AND a short description of its content,
        e.g. "the left screen displays the night market photo from image 1, the right screen displays the business card from image 2"
        (bare "image 1/image 2" without descriptions often makes klein reuse one image everywhere).
    keep_size: output canvas follows image1 (for editing a single photo) instead of aspect/size.
    Returns the image plus a download URL (curl -o file.png URL).""")
def generate_image(prompt: str, model: str = "klein", aspect: str = "", size: str = "1.5k", width: int = 0, height: int = 0,
                   seed: int | None = None, negative: str = "", auto_start: bool = False,
                   images: list[str] | None = None, keep_size: bool = False) -> list:
    if not (width and height):
        a, b = (float(x) for x in (aspect or "1:1").split(":"))
        side = {"1k": 1024, "1.5k": 1536, "2k": 2048}.get(size.lower(), 1536)
        px = side * side
        width = int(round((px * a / b) ** 0.5 / 32)) * 32
        height = int(round((px * b / a) ** 0.5 / 32)) * 32
    body = {"prompt": prompt, "model": model, "width": width, "height": height, "negative": negative, "auto_start": auto_start}
    if seed is not None:
        body["seed"] = seed
    if images:
        body["images"] = images
    if keep_size:
        body["keep_size"] = True
    req = urllib.request.Request(API + "/generate", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    r = _call(req, 2000)
    data, info = r.read(), r.headers.get("X-Gen-Info", "")
    name = time.strftime("%Y%m%d-%H%M%S") + f"-{os.getpid()}-{int(time.time() * 1000) % 1000}.png"
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)
    return [Image(data=data, format="png"), f"saved: {OUT}/{name}\ndownload: {PUBLIC}/files/{name}\n{info}"]


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
