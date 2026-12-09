# ComfyUI 產圖 MCP 伺服器

讓 LLM 用戶端 (Claude Code、Claude Desktop、OpenCode、Open WebUI …) 透過**自架的 [ComfyUI](https://github.com/comfyanonymous/ComfyUI)**，在自己的 GPU 上產生與編修圖片的 [Model Context Protocol](https://modelcontextprotocol.io) (MCP) 伺服器。模型是 **FLUX.2 [klein] 4B** (Apache-2.0，公司可用)。

- 作者：Jason Cheng (Jason Tools)
- 授權：MIT
- 版本：1.0.0
- 傳輸：`streamable-http`，路徑 `/mcp` (連接埠 8190)
- 語言：[English](README.md) · [繁體中文](README_zh-TW.md)

---

## 架構

```
MCP 用戶端 ──/mcp:8190──> mcp_comfyui.py ──HTTP:8189──> imgapi.py ──> comfy-gen ──HTTP:8188──> ComfyUI
```

- `mcp_comfyui.py`：MCP 伺服器 (4 個工具)，只跟 imgapi 溝通。
- `imgapi.py`：ComfyUI 前面的小型 HTTP API (只用標準函式庫)，也可以直接用腳本或 `curl` 呼叫。
- `comfy-gen`：命令列產圖工具，組出 FLUX.2 klein 工作流程 (最多 10 張參考圖)，送進 ComfyUI 並存成 PNG。

## 與官方 comfy-mcp 的差別

[comfy-mcp](https://github.com/Comfy-Org/comfy-mcp) 是 Comfy-Org 的官方版，功能完整：約 40 個工具，可以跑任意工作流程與範本、搜尋節點與模型、安裝節點、下載模型、啟動或更新 ComfyUI。每個用戶端要在本機安裝 (stdio，搭配 `comfy-cli`)，授權為 AGPL-3.0 或商業授權。

這個伺服器只做一件事：

- **只有產圖與修圖**：4 個工具，固定的 FLUX.2 klein 工作流程，可指定比例、尺寸與最多 10 張參考圖，小模型也能正確使用。
- **一個共用服務**：在 GPU 主機上提供 streamable HTTP 端點，用戶端只需要網址。
- **內建 GPU 共用**：可以在 ComfyUI 與另一個服務 (例如 LLM 服務) 之間切換 GPU，並提示模型先詢問使用者。
- **影響範圍小**：不能安裝節點、下載模型或修改 ComfyUI。
- **MIT 授權**，只需要 `mcp<2`；imgapi 只用 Python 標準函式庫。

需要讓 AI 助手自行組合、執行任意 ComfyUI 工作流程時，請用 comfy-mcp。

## 工具

- `image_status`：ComfyUI 是否在執行 (有設定共用 GPU 的服務時，一併回報它的狀態)。
- `list_models`：可用模型 (目前只有 `klein`)。
- `switch_gpu(to)`：啟動 ComfyUI，或把 GPU 還給共用 GPU 的服務。工具說明會要求模型先詢問使用者。
- `generate_image(prompt, model="klein", aspect, size="1.5k", width, height, seed, negative, auto_start=False, images, keep_size=False)`
  - `aspect`：`1:1`、`3:4`、`4:3`、`2:3`、`3:2`、`9:16`、`16:9`、`21:9`；`size`：`1k` (約 1 MP)、`1.5k` (約 2.25 MP)、`2k` (約 4 MP)。
  - `width`／`height`：指定像素 (32 的倍數)，會蓋過 `aspect`／`size`。
  - `images`：最多 10 張參考圖 (上傳 id 或 http(s) 網址)，用來合成或編修；`keep_size` 讓輸出尺寸跟第 1 張圖一樣。
  - `auto_start`：ComfyUI 沒在執行時自動啟動 (會停掉共用 GPU 的服務)。
  - 回傳圖片與下載網址。

提示詞用英文效果最好；klein 畫不出中文字。

## imgapi 端點

- `GET /status` → `{"comfyui": true|false}`，有設定時再加上 `"<GPU_EXCLUSIVE_NAME>": true|false`。
- `POST /generate` (JSON 或 multipart)／`GET /generate?prompt=…` → `image/png`，產圖資訊放在 `X-Gen-Info` 標頭。
- `POST /upload` (multipart，欄位名稱 `file`，可重複) → `{"ids": [...]}`，給 `images` 使用。
- `POST /switch?to=comfyui|<GPU_EXCLUSIVE_NAME>` → 狀態加上 `rc`。
- `GET /files/<name>` → MCP 伺服器存下的檔案。

imgapi **沒有認證**，請綁在信任的網路 (`IMGAPI_HOST`) 或放在反向代理後面。參考圖網址若解析到私有、loopback 或 link-local 位址會被拒絕，除非設定 `IMGAPI_ALLOW_PRIVATE_URLS=1`。

## 需求

- ComfyUI，並放好這些檔案：
  - `models/diffusion_models/flux-2-klein-4b.safetensors`
  - `models/text_encoders/qwen_3_4b.safetensors`
  - `models/vae/flux2-vae.safetensors`
- Python 3.10 以上；MCP 伺服器需要 `mcp<2` (mcp 2.x 把 FastMCP 搬走了)。
- 一支用 `start` 參數啟動 ComfyUI 的腳本 (`COMFY_CONTROL`)，`auto_start` 與 `switch_gpu` 會用到。

## 安裝 (systemd --user)

```bash
git clone https://github.com/jasoncheng7115/jasontools-mcp.git
cp -r jasontools-mcp/mcp_comfyui ~/mcp_comfyui
python3 -m venv ~/mcp_comfyui/venv
~/mcp_comfyui/venv/bin/pip install "mcp<2"
cp ~/mcp_comfyui/mcp_comfyui.example.env ~/.config/mcp_comfyui.env   # 依環境修改
# 在 ~/.config/systemd/user/ 建立下面兩個服務檔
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

在 Claude Code 註冊：

```bash
claude mcp add --transport http --scope user comfyui-image http://gpu-host.example.com:8190/mcp
```

## 設定

兩個服務都讀 `~/.config/mcp_comfyui.env`。

- `IMGAPI_URL`：MCP 伺服器呼叫 imgapi 的網址 (預設 `http://127.0.0.1:8189`)。
- `IMGAPI_PUBLIC_URL`：使用者連得到的 imgapi 網址，用在下載與上傳提示 (預設同 `IMGAPI_URL`)。
- `COMFY_URL`：ComfyUI 網址 (預設 `http://127.0.0.1:8188`)。
- `COMFY_OUT_DIR`／`COMFY_IN_DIR`：產出的圖片／上傳的參考圖 (預設 `~/ComfyUI-ops/out`、`~/ComfyUI-ops/in`)。MCP 伺服器與 imgapi 必須共用 `COMFY_OUT_DIR`。
- `COMFY_GEN`：`comfy-gen` 路徑 (預設與 `imgapi.py` 同目錄)。
- `COMFY_CONTROL`：ComfyUI 啟動腳本 (預設 `~/ComfyUI-ops/comfyui-control`)。
- `MCP_SERVER_NAME`、`MCP_HOST`、`MCP_PORT`：預設 `comfyui-image`、`0.0.0.0`、`8190`。
- `IMGAPI_HOST`、`IMGAPI_PORT`：預設 `0.0.0.0`、`8189`。
- 共用 GPU (選用，例如同一張 GPU 也跑 LLM 服務)：
  - `GPU_EXCLUSIVE_NAME`：服務名稱，用在 `/status` 的鍵與 `switch_gpu` 的目標。
  - `GPU_EXCLUSIVE_UNIT`：它的 systemd --user 服務 (預設 `<name>.service`)。
  - `GPU_EXCLUSIVE_CONTROL`：用 `start` 參數啟動它 (並停掉 ComfyUI) 的腳本。
- `IMGAPI_ALLOW_PRIVATE_URLS`：設為 `1` 時，參考圖網址可以指向私有位址 (預設 `0`)。

## 變更紀錄

- **v1.0.0** — 第一個公開版本 (2026-10 起實際使用)。寫死的設定改成環境變數；imgapi 預設拒絕指向私有位址的參考圖網址，轉址時也會重新檢查，任何錯誤路徑都會刪除暫存檔。
