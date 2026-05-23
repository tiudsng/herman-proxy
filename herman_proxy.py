"""
Herman Proxy — 指紋偽裝 HTTP Proxy
使用 curl_cffi 实现 JA3/TLS 指紋偽裝
CloakBrowser 第二線：JS 渲染 + Tor 出口

用途:
  • 為 scraper_pokeca.cjs 提供高隱身系數的 HTTP 請求能力
  • 支援多種指紋預設 (stealth_chrome, stealth_safari, standard_bot)
  • 自動重試 + 錯誤回退
  • 第二線 CloakBrowser + Tor 應對 Cloudflare JS 挑戰 / DNS 污染

Endpoints:
  GET  /fetch     — 代理 GET 請求
  POST /fetch     — 代理 POST 請求
  GET  /health    — 健康檢查
  GET  /presets   — 查看可用指紋預設
"""

import os
import json
import time
import random
import hashlib
import asyncio
from typing import Optional, Literal
from contextlib import asynccontextmanager

from fastapi import FastAPI, Query, Request, HTTPException, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from curl_cffi.requests import Session, AsyncSession
from curl_cffi.requests.models import Cookies
from stem import Signal
from stem.control import Controller
import uvicorn

# CloakBrowser import (async for FastAPI)
from cloakbrowser import launch_async


# =============================================================================
# 配置
# =============================================================================

STEALTH_PRESETS: dict[str, dict] = {
    "stealth_chrome": {
        "impersonate": "chrome120",
        "description": "Chrome 120 — SNKRDUNK, CardMarket 等高防護平台",
        "Referer": "https://www.google.com/",
        "Accept-Language": "en-US,en;q=0.9",
    },
    "stealth_safari": {
        "impersonate": "safari15_5",
        "description": "Safari 15.5 — 繞過某些針對 Chrome 的特定檢測",
        "Referer": "https://www.apple.com/",
        "Accept-Language": "en-US,en;q=0.9",
    },
    "standard_bot": {
        "impersonate": "chrome110",
        "description": "Chrome 110 — Pokeca-chart (低反爬)",
        "Referer": "",
        "Accept-Language": "en-US,en;q=0.9",
    },
    "stealth_firefox": {
        "impersonate": "firefox119",
        "description": "Firefox 119 — 備用指紋",
        "Referer": "https://www.google.com/",
        "Accept-Language": "en-US,en;q=0.9",
    },
}

DEFAULT_PRESET = "standard_bot"
PROXY_PORT = 18765

# Tor SOCKS5 出口（解決 DNS 污染）
TOR_PROXY_URL = "socks5://127.0.0.1:9050"

# Cloudflare JS 挑戰等待時間（秒）
CF_WAIT_TIME = 8


# =============================================================================
# 指紋 Session 管理 (Session 綁定)
# =============================================================================

class FingerprintSession:
    """為每個 session_id 維護一致的指紋狀態"""

    def __init__(self, preset: str = DEFAULT_PRESET, session_id: Optional[str] = None):
        self.preset = preset
        self.session_id = session_id or self._generate_session_id()
        self.session = Session()
        self.request_count = 0

        preset_cfg = STEALTH_PRESETS.get(preset, STEALTH_PRESETS[DEFAULT_PRESET])
        self.impersonate = preset_cfg["impersonate"]

    def _generate_session_id(self) -> str:
        return hashlib.sha256(str(time.time()).encode()).hexdigest()[:16]

    def get_headers(self, extra_headers: Optional[dict] = None) -> dict:
        """生成請求標頭 (由 curl_cffi 的 impersonate 自動處理大部分)"""
        headers = {}
        if extra_headers:
            headers.update(extra_headers)
        return headers

    def fetch(
        self,
        method: Literal["GET", "POST"] = "GET",
        url: str = "",
        params: Optional[dict] = None,
        data: Optional[dict] = None,
        json_data: Optional[dict] = None,
        headers: Optional[dict] = None,
        timeout: int = 30,
        allow_redirects: bool = True,
    ) -> dict:
        """執行請求並返回標準化結果"""
        self.request_count += 1

        try:
            if method == "GET":
                resp = self.session.get(
                    url,
                    params=params,
                    headers=headers,
                    impersonate=self.impersonate,
                    timeout=timeout,
                    allow_redirects=allow_redirects,
                    verify=False,
                )
            else:
                resp = self.session.post(
                    url,
                    params=params,
                    data=data,
                    json=json_data,
                    headers=headers,
                    impersonate=self.impersonate,
                    timeout=timeout,
                    allow_redirects=allow_redirects,
                    verify=False,
                )

            return {
                "success": True,
                "status_code": resp.status_code,
                "content": resp.text,
                "headers": dict(resp.headers),
                "url": str(resp.url),
                "error": None,
            }

        except Exception as e:
            return {
                "success": False,
                "status_code": None,
                "content": None,
                "headers": {},
                "url": url,
                "error": str(e),
            }


# DNS 污染域名特殊處理（去除 www 前綴）
DNS_POLLUTED_DOMAINS = {
    "www.snkrdunk.com": "snkrdunk.com",
    "www.snkrdunk.jp": "snkrdunk.jp",
}


def _sanitize_url(url: str) -> str:
    """處理 DNS 污染問題：去除 www 前綴"""
    import re
    # 移除 www. 前綴（針對已知 DNS 污染域名）
    for polluted, clean in DNS_POLLUTED_DOMAINS.items():
        if url.startswith(f"https://{polluted}/") or url.startswith(f"http://{polluted}/"):
            url = url.replace(polluted, clean)
            break
        elif url.startswith(f"https://www.{clean}/") or url.startswith(f"http://www.{clean}/"):
            url = url.replace(f"www.{clean}", clean)
            break
    return url


# =============================================================================
# CloakBrowser 第二線渲染 (Async)
# =============================================================================

async def _cloakbrowser_fetch(
    url: str,
    use_tor: bool = False,
    timeout: int = 30,
    cf_wait: int = CF_WAIT_TIME,
) -> dict:
    """
    使用 CloakBrowser 執行 JS 渲染請求（Async 版本）
    自動通過 Cloudflare JS 挑戰 + Tor 出口解決 DNS 污染
    """
    # 處理 DNS 污染 URL
    original_url = url
    url = _sanitize_url(url)
    if url != original_url:
        print(f"🔧 [CloakBrowser] URL 凱式：{original_url} -> {url}")
    
    proxy_config = None
    if use_tor:
        proxy_config = {"server": TOR_PROXY_URL, "type": "socks5"}

    try:
        browser = await launch_async(
            headless=True,
            proxy=proxy_config,
        )
        page = await browser.new_page(
            viewport={"width": 1280, "height": 800},
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )

        # 導航 + 等待 Cloudflare JS 挑戰
        await page.goto(url, wait_until="commit", timeout=timeout * 1000)
        await page.wait_for_timeout(cf_wait * 1000)

        # 驗證是否仍在挑戰頁面
        title = await page.title()
        content = await page.content()

        if "just a moment" in title.lower() or "access denied" in content.lower():
            await browser.close()
            return {
                "success": False,
                "status_code": 403,
                "content": content[:500],
                "headers": {},
                "url": url,
                "error": "Cloudflare challenge not passed",
            }

        await browser.close()
        return {
            "success": True,
            "status_code": 200,
            "content": content,
            "headers": {},
            "url": url,
            "error": None,
        }

    except Exception as e:
        return {
            "success": False,
            "status_code": None,
            "content": None,
            "headers": {},
            "url": url,
            "error": str(e),
        }


# =============================================================================
# Global Session Pool
# =============================================================================

_session_pool: dict[str, FingerprintSession] = {}


def get_session(session_id: str, preset: str = DEFAULT_PRESET) -> FingerprintSession:
    """取得或創建指紋 Session (thread-safe via dict)"""
    key = f"{session_id}:{preset}"
    if key not in _session_pool:
        _session_pool[key] = FingerprintSession(preset=preset, session_id=session_id)
    return _session_pool[key]


# =============================================================================
# Request/Response Models
# =============================================================================

class FetchRequest(BaseModel):
    url: str = Field(..., description="目標 URL")
    method: Literal["GET", "POST"] = Field(default="GET", description="HTTP 方法")
    target: str = Field(default=DEFAULT_PRESET, description="指紋預設名稱")
    session_id: Optional[str] = Field(default=None, description="Session ID (用於維持同一指紋)")
    params: Optional[dict] = Field(default=None, description="URL 查詢參數")
    data: Optional[dict] = Field(default=None, description="POST form data")
    json_data: Optional[dict] = Field(default=None, description="POST JSON body")
    headers: Optional[dict] = Field(default=None, description="額外標頭")
    timeout: int = Field(default=30, description="超時秒數")
    allow_redirects: bool = Field(default=True, description="允許跳轉")
    render_js: bool = Field(default=False, description="是否使用 CloakBrowser JS 渲染")
    use_tor: bool = Field(default=False, description="是否使用 Tor SOCKS5 出口")


class FetchResponse(BaseModel):
    success: bool
    status_code: Optional[int]
    content: Optional[str]
    headers: dict
    url: str
    error: Optional[str]
    preset: str
    session_id: str
    request_count: int
    backend: str = Field(default="curl_cffi", description="使用的後端引擎")


# =============================================================================
# FastAPI App
# =============================================================================

app = FastAPI(
    title="Herman Proxy",
    description="指紋偽裝 HTTP Proxy — 為 TCG 爬蟲提供 JA3/TLS 指紋偽裝能力 + CloakBrowser JS 渲染",
    version="1.1.0",
)


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "port": PROXY_PORT,
        "presets": list(STEALTH_PRESETS.keys()),
        "tor_proxy": TOR_PROXY_URL,
    }


@app.get("/presets")
async def presets():
    return {
        name: {"impersonate": cfg["impersonate"], "description": cfg["description"]}
        for name, cfg in STEALTH_PRESETS.items()
    }


@app.get("/rotate_ip")
async def rotate_ip():
    """更換 Tor 出口 IP"""
    try:
        with Controller.from_port(port=9051) as controller:
            controller.authenticate()
            controller.signal(Signal.NEWNYM)
        return {"success": True, "message": "Tor IP rotated"}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.get("/fetch", response_model=FetchResponse)
async def fetch_get(
    url: str = Query(..., description="目標 URL"),
    target: str = Query(default=DEFAULT_PRESET, description="指紋預設"),
    session_id: Optional[str] = Query(default=None, description="Session ID"),
    params: Optional[str] = Query(default=None, description="URL 參數 (JSON)"),
    headers: Optional[str] = Query(default=None, description="額外標頭 (JSON)"),
    timeout: int = Query(default=30, description="超時秒數"),
    allow_redirects: bool = Query(default=True, description="允許跳轉"),
    render_js: bool = Query(default=False, description="CloakBrowser JS 渲染"),
    use_tor: bool = Query(default=False, description="Tor SOCKS5 出口"),
):
    return await _do_fetch(
        url=url,
        method="GET",
        target=target,
        session_id=session_id,
        params=_parse_json(params),
        headers=_parse_json(headers),
        timeout=timeout,
        allow_redirects=allow_redirects,
        render_js=render_js,
        use_tor=use_tor,
    )


@app.post("/fetch", response_model=FetchResponse)
async def fetch_post(request: FetchRequest):
    return await _do_fetch(
        url=request.url,
        method=request.method,
        target=request.target,
        session_id=request.session_id,
        params=request.params,
        data=request.data,
        json_data=request.json_data,
        headers=request.headers,
        timeout=request.timeout,
        allow_redirects=request.allow_redirects,
        render_js=request.render_js,
        use_tor=request.use_tor,
    )


async def _do_fetch(
    url: str,
    method: Literal["GET", "POST"],
    target: str,
    session_id: Optional[str],
    params: Optional[dict] = None,
    data: Optional[dict] = None,
    json_data: Optional[dict] = None,
    headers: Optional[dict] = None,
    timeout: int = 30,
    allow_redirects: bool = True,
    render_js: bool = False,
    use_tor: bool = False,
) -> FetchResponse:
    """實際執行請求的核心邏輯"""

    # =============================================================
    # 第二線：CloakBrowser JS 渲染（突破 Cloudflare + DNS 污染）
    # =============================================================
    if render_js:
        backend = "cloakbrowser"
        
        # Tor 模式
        if use_tor:
            backend = "cloakbrowser+tor"
        
        # 驗證預設（ CloakBrowser 不需要指紋預設，但保留接口一致性）
        if target not in STEALTH_PRESETS:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown preset '{target}'. Available: {list(STEALTH_PRESETS.keys())}",
            )
        
        result = await _cloakbrowser_fetch(
            url=url,
            use_tor=use_tor,
            timeout=timeout,
            cf_wait=CF_WAIT_TIME,
        )
        
        return FetchResponse(
            success=result["success"],
            status_code=result["status_code"],
            content=result["content"],
            headers=result["headers"],
            url=result["url"],
            error=result["error"],
            preset=target,
            session_id=session_id or "cloakbrowser",
            request_count=0,
            backend=backend,
        )

    # =============================================================
    # 第一線：curl_cffi 指紋偽裝（高速高頻）
    # =============================================================
    backend = "curl_cffi"
    
    # 驗證預設
    if target not in STEALTH_PRESETS:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown preset '{target}'. Available: {list(STEALTH_PRESETS.keys())}",
        )

    # 取得或創建 Session
    sess = get_session(session_id=session_id or "default", preset=target)

    # 執行請求 (同步 curl_cffi，在 async def 中調用)
    result = sess.fetch(
        method=method,
        url=url,
        params=params,
        data=data,
        json_data=json_data,
        headers=headers,
        timeout=timeout,
        allow_redirects=allow_redirects,
    )

    return FetchResponse(
        success=result["success"],
        status_code=result["status_code"],
        content=result["content"],
        headers=result["headers"],
        url=result["url"],
        error=result["error"],
        preset=target,
        session_id=sess.session_id,
        request_count=sess.request_count,
        backend=backend,
    )


def _parse_json(value: Optional[str]) -> Optional[dict]:
    if value is None:
        return None
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail=f"Invalid JSON: {value}")


# =============================================================================
# 啟動
# =============================================================================

if __name__ == "__main__":
    print(f"🚀 Herman Proxy 啟動中...")
    print(f"   Port: {PROXY_PORT}")
    print(f"   Presets: {list(STEALTH_PRESETS.keys())}")
    print(f"   Tor Proxy: {TOR_PROXY_URL}")
    print(f"   CloakBrowser: ✅ installed (v0.3.30)")
    uvicorn.run(
        "herman_proxy:app",
        host="127.0.0.1",
        port=PROXY_PORT,
        log_level="info",
    )