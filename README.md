# Herman Proxy

指紋偽裝 HTTP Proxy — 為 TCG 爬蟲提供 JA3/TLS 指紋偽裝能力 + CloakBrowser JS 渲染 + Tor 出口。

## 功能

- **第一線** `curl_cffi`：高速指紋偽裝
- **第二線** `CloakBrowser`：JS 渲染突破 Cloudflare
- **Tor SOCKS5**：解決 DNS 污染問題
- **URL 凱式**：自動去除 www 前綴
- **IP 更換** `/rotate_ip`：Tor 出口 IP 輪換

## API

```bash
# 高速抓取
curl "http://127.0.0.1:18765/fetch?url=https://example.com&target=stealth_chrome"

# JS 渲染 + Tor 出口
curl "http://127.0.0.1:18765/fetch?url=https://snkrdunk.com/en/&target=stealth_chrome&render_js=true&use_tor=true"

# 更換 Tor IP
curl "http://127.0.0.1:18765/rotate_ip"
```

## 啟動

```bash
cd /data/llama && python3 herman_proxy.py
```
