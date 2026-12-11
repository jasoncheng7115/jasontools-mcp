#!/usr/bin/env python3
"""
ComfyUI Image MCP Server - image generation (MOSS-Image, Z-Image-Turbo, FLUX.2 klein 4B) through a local ComfyUI.

The MCP tools call imgapi.py (a small HTTP API in front of ComfyUI, same directory), which
runs comfy-gen to build and submit the ComfyUI workflow. This server only talks to imgapi.

Author: Jason Cheng (Jason Tools)
Version: 1.1.1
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

Changes in 1.1.1:
- moss: skip layer guidance (the model's default, missing in 1.1.0) and cfg 3; Chinese text and layouts
  were often garbled without it.
- moss prompting advice: describe the image in English and put the Chinese text in English double
  quotes; large text is the most accurate, small or rare characters fail.

Changes in 1.1.0:
- New models "moss" (MOSS-Image SFT, best at multi-line Chinese text) and "zimage" (Z-Image-Turbo,
  short Chinese text, fast); both Apache-2.0 and text-to-image only.
- The default model is now moss; when images are given without a model, klein is used. moss or
  zimage with images/keep_size is refused.
- generate_image: model is an enum, new steps parameter, size defaults to 1k for moss (1.5k for the
  others); the description says which model to use when.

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
from typing import Literal

from mcp.server.fastmcp import FastMCP, Image

__version__ = "1.1.1"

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
        {"name": "moss", "default": True, "model": "MOSS-Image SFT (bf16)", "license": "Apache-2.0", "company_use": True,
         "developer": "OpenMOSS (Fudan University, China)",
         "notes": "15 steps, ~50s at 1k (+20-40s for the first image after switching models); best at Chinese text "
                  "including multi-line posters, menus and signs. Describe the scene, style and layout in English and put "
                  "the Chinese text in English double quotes, e.g. a title reads \"開源企業應用架構\". Large text is the most "
                  "accurate; small text and rare characters fail consistently (e.g. 擬, 牆; 網路 becomes 網絡) - reword "
                  "them. May add a few small unrequested characters. About 1MP is recommended (size 1k, the default for "
                  "moss); text-to-image only"},
        {"name": "zimage", "default": False, "model": "Z-Image-Turbo (bf16)", "license": "Apache-2.0", "company_use": True,
         "developer": "Tongyi-MAI (Alibaba, China)",
         "notes": "8 steps, ~14s at 1344x768, ~22s at 1536x1024; short Chinese text (signs, cards, titles), much faster than "
                  "moss - put the text in 「」 and keep it short; Chinese prompts OK; long passages may mix in simplified "
                  "characters, drop or repeat lines; text-to-image only (no reference images)"},
        {"name": "klein", "default": False, "model": "FLUX.2 [klein] 4B distilled", "license": "Apache-2.0", "company_use": True,
         "notes": "4 steps, ~6-13s; best realism/portraits; English prompts; the only model with reference images "
                  "(used automatically when images are given); cannot render Chinese text"},
    ]


@mcp.tool()
@_doc(f"""Generate an image.
    model (all Apache-2.0, OK for company/commercial use; moss and zimage were developed in China):
      "moss" (default) = MOSS-Image (OpenMOSS, Fudan): best for Chinese text, including multi-line posters, menus and
        boards. Write the prompt in English (scene, style, layout) and put the exact Chinese text in English double
        quotes, e.g. a title reads "開源企業應用架構". Large text is the most accurate; small text and rare characters
        fail consistently (e.g. 擬, 牆; 網路 becomes 網絡) - use other wording for those. May add a few small unrequested
        characters. Slow: ~50s per image at 1k, 20-40s more for the first image after switching models. Text-to-image only.
      "zimage" = Z-Image-Turbo (Tongyi-MAI, Alibaba): short Chinese text (signs, titles), ~14s. Chinese prompts OK; put the
        text in 「」 and keep it short (long passages may get simplified characters, missing or repeated lines).
        Text-to-image only.
      "klein" = FLUX.2 klein 4B: realism/portraits, reference images, fastest (~6-13s). Cannot render Chinese text.
        Translate the request to English (Chinese prompts are understood but less precise).
      If images are given and model is not set, klein is used; moss/zimage with images is an error.
    aspect: ratio like "1:1", "3:4", "4:3", "2:3", "3:2", "9:16", "16:9", "21:9" (default 1:1).
    size: "1k" (~1MP, fast), "1.5k" (~2.25MP), "2k" (~4MP, slower). Default: 1k for moss (its recommended size), 1.5k for
      zimage and klein.
    width/height: exact pixels (multiples of 32); overrides aspect/size when both given.
    steps: sampling steps, 0 = model default (moss 15, zimage 8, klein 4). More steps are slower and rarely better.
    auto_start=True starts ComfyUI if not running - {_STOPS}.
    images (klein only): up to 10 reference images to compose/edit, given as upload ids or http(s) URLs.
      To use local files, first upload them from the shell:
        curl -s -F file=@a.png -F file=@b.png {PUBLIC}/upload   -> {{"ids": ["...png", ...]}}
      Write the prompt in English and refer to each reference by number AND a short description of its content,
        e.g. "the left screen displays the night market photo from image 1, the right screen displays the business card from image 2"
        (bare "image 1/image 2" without descriptions often makes klein reuse one image everywhere).
    keep_size (klein only): output canvas follows image1 (for editing a single photo) instead of aspect/size.
    Returns the image plus a download URL (curl -o file.png URL).""")
def generate_image(prompt: str, model: Literal["moss", "zimage", "klein"] | None = None, aspect: str = "", size: str = "",
                   width: int = 0, height: int = 0, steps: int = 0, seed: int | None = None, negative: str = "",
                   auto_start: bool = False, images: list[str] | None = None, keep_size: bool = False) -> list:
    if not model:
        model = "klein" if images else "moss"
    if model != "klein" and (images or keep_size):
        raise ValueError(f"{model} does not support reference images (images/keep_size); use model=\"klein\"")
    if not 0 <= steps <= 50:
        raise ValueError("steps must be 1-50 (0 = model default)")
    if not (width and height):
        a, b = (float(x) for x in (aspect or "1:1").split(":"))
        side = {"1k": 1024, "1.5k": 1536, "2k": 2048}.get((size or ("1k" if model == "moss" else "1.5k")).lower(), 1536)
        px = side * side
        width = int(round((px * a / b) ** 0.5 / 32)) * 32
        height = int(round((px * b / a) ** 0.5 / 32)) * 32
    body = {"prompt": prompt, "model": model, "width": width, "height": height, "negative": negative, "auto_start": auto_start}
    if steps:
        body["steps"] = steps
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
