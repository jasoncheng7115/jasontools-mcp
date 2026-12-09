# ComfyUI Image MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server that lets LLM clients (Claude Code, Claude Desktop, OpenCode, Open WebUI …) generate and edit images on your own GPU through a **self-hosted [ComfyUI](https://github.com/comfyanonymous/ComfyUI)** running **FLUX.2 [klein] 4B** (Apache-2.0, fine for company use).

- **Author:** Jason Cheng (Jason Tools)
- **License:** MIT
- **Version:** 1.0.0
- **Transport:** `streamable-http` at `/mcp` (port 8190)
- **Languages:** [English](README.md) · [繁體中文](README_zh-TW.md)

---

## How it fits together

```
MCP client ──/mcp:8190──> mcp_comfyui.py ──HTTP:8189──> imgapi.py ──> comfy-gen ──HTTP:8188──> ComfyUI
```

- `mcp_comfyui.py` — the MCP server (4 tools). It only talks to imgapi.
- `imgapi.py` — a small HTTP API in front of ComfyUI (standard library only). Usable on its own from scripts or `curl`.
- `comfy-gen` — command-line generator: builds the FLUX.2 klein workflow (with up to 10 reference images), submits it to ComfyUI and saves the PNG.

## Compared with Comfy-Org's comfy-mcp

[comfy-mcp](https://github.com/Comfy-Org/comfy-mcp) is the official, full-featured server: about 40 tools to run any workflow or template, search nodes and models, install nodes, download models and launch or update ComfyUI. Each client installs it locally (stdio, with `comfy-cli`), and it is licensed AGPL-3.0 or commercial.

This server does one job instead:

- **Image generation and editing only** — 4 tools, a fixed FLUX.2 klein workflow with aspect, size and up to 10 reference images, so small local models use it correctly.
- **One shared service** — a streamable HTTP endpoint on the GPU host; clients only need the URL.
- **GPU sharing built in** — can hand the GPU between ComfyUI and another service (e.g. an LLM server), and tells the model to ask the user first.
- **Small blast radius** — cannot install nodes, download models or change ComfyUI.
- **MIT**, `mcp<2` only; imgapi uses the Python standard library.

Use comfy-mcp if you want an agent to build and run arbitrary ComfyUI workflows.

## Tools

- `image_status` — is ComfyUI running (and the GPU-sharing service, if configured).
- `list_models` — available models (currently `klein`).
- `switch_gpu(to)` — start ComfyUI, or hand the GPU back to the GPU-sharing service. The description tells the model to ask the user first.
- `generate_image(prompt, model="klein", aspect, size="1.5k", width, height, seed, negative, auto_start=False, images, keep_size=False)`
  - `aspect`: `1:1`, `3:4`, `4:3`, `2:3`, `3:2`, `9:16`, `16:9`, `21:9`; `size`: `1k` (~1 MP), `1.5k` (~2.25 MP), `2k` (~4 MP).
  - `width`/`height`: exact pixels (multiples of 32), overriding `aspect`/`size`.
  - `images`: up to 10 reference images (upload ids or http(s) URLs) to compose or edit; `keep_size` makes the output follow image 1.
  - `auto_start`: start ComfyUI if it is not running (this stops the GPU-sharing service).
  - Returns the image and a download URL.

Prompts work best in English; klein cannot render Chinese text.

## imgapi endpoints

- `GET /status` → `{"comfyui": true|false}` plus `"<GPU_EXCLUSIVE_NAME>": true|false` when configured.
- `POST /generate` (JSON or multipart) / `GET /generate?prompt=…` → `image/png`; generation info in the `X-Gen-Info` header.
- `POST /upload` (multipart, field name `file`, repeatable) → `{"ids": [...]}` for `images`.
- `POST /switch?to=comfyui|<GPU_EXCLUSIVE_NAME>` → status plus `rc`.
- `GET /files/<name>` → files saved by the MCP server.

imgapi has **no authentication**. Bind it to a trusted network (`IMGAPI_HOST`) or put it behind a reverse proxy. Reference image URLs that resolve to private, loopback or link-local addresses are refused unless `IMGAPI_ALLOW_PRIVATE_URLS=1`.

## Requirements

- ComfyUI with these files:
  - `models/diffusion_models/flux-2-klein-4b.safetensors`
  - `models/text_encoders/qwen_3_4b.safetensors`
  - `models/vae/flux2-vae.safetensors`
- Python 3.10+; the MCP server needs `mcp<2` (FastMCP moved in mcp 2.x).
- A script that starts ComfyUI when called with `start` (`COMFY_CONTROL`), used by `auto_start` and `switch_gpu`.

## Installation (systemd --user)

```bash
git clone https://github.com/jasoncheng7115/jasontools-mcp.git
cp -r jasontools-mcp/mcp_comfyui ~/mcp_comfyui
python3 -m venv ~/mcp_comfyui/venv
~/mcp_comfyui/venv/bin/pip install "mcp<2"
cp ~/mcp_comfyui/mcp_comfyui.example.env ~/.config/mcp_comfyui.env   # edit it
# create the two units below in ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now imgapi.service imgmcp.service
```

`~/.config/systemd/user/imgapi.service`:

```ini
[Unit]
Description=mcp_comfyui image API (port 8189) in front of ComfyUI
After=network-online.target

[Service]
EnvironmentFile=-%h/.config/mcp_comfyui.env
ExecStart=/usr/bin/python3 %h/mcp_comfyui/imgapi.py
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
```

`~/.config/systemd/user/imgmcp.service`:

```ini
[Unit]
Description=mcp_comfyui MCP server (port 8190)
After=imgapi.service

[Service]
EnvironmentFile=-%h/.config/mcp_comfyui.env
ExecStart=%h/mcp_comfyui/venv/bin/python %h/mcp_comfyui/mcp_comfyui.py
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
```

Register it in Claude Code:

```bash
claude mcp add --transport http --scope user comfyui-image http://gpu-host.example.com:8190/mcp
```

## Configuration

Both units read `~/.config/mcp_comfyui.env`.

- `IMGAPI_URL` — imgapi URL used by the MCP server (default `http://127.0.0.1:8189`).
- `IMGAPI_PUBLIC_URL` — imgapi URL users can reach, shown in download and upload hints (default: `IMGAPI_URL`).
- `COMFY_URL` — ComfyUI URL (default `http://127.0.0.1:8188`).
- `COMFY_OUT_DIR` / `COMFY_IN_DIR` — generated files / uploaded references (default `~/ComfyUI-ops/out`, `~/ComfyUI-ops/in`). The MCP server and imgapi must share `COMFY_OUT_DIR`.
- `COMFY_GEN` — path of `comfy-gen` (default: next to `imgapi.py`).
- `COMFY_CONTROL` — ComfyUI start script (default `~/ComfyUI-ops/comfyui-control`).
- `MCP_SERVER_NAME`, `MCP_HOST`, `MCP_PORT` — default `comfyui-image`, `0.0.0.0`, `8190`.
- `IMGAPI_HOST`, `IMGAPI_PORT` — default `0.0.0.0`, `8189`.
- GPU sharing (optional, for a GPU that also runs e.g. an LLM server):
  - `GPU_EXCLUSIVE_NAME` — its name, used as the `/status` key and the `switch_gpu` target.
  - `GPU_EXCLUSIVE_UNIT` — its systemd --user unit (default `<name>.service`).
  - `GPU_EXCLUSIVE_CONTROL` — script that starts it (and stops ComfyUI) when called with `start`.
- `IMGAPI_ALLOW_PRIVATE_URLS` — `1` lets reference image URLs point to private addresses (default `0`).

## Changelog

- **v1.0.0** — First public release (in use since 2026-10). Hard-coded settings moved to environment variables; imgapi refuses reference image URLs on private addresses by default, re-checks redirects, and removes its temporary file on every error path.
