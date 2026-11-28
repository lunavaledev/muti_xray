# encoding: utf-8
import base64
import json
import os
import subprocess
import sys
from typing import List


def _safe_print(msg: str) -> None:
    try:
        print(msg)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, "encoding", None) or "utf-8"
        sys.stdout.buffer.write((msg + "\n").encode(enc, errors="replace"))
        sys.stdout.flush()

from models import VmessInbound, VlessInbound, Socks5Inbound, ShadowsocksInbound, TrojanInbound


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def vmess_link(node: VmessInbound, client_ip: str) -> str:
    cfg: dict = {
        "v": "2",
        "ps": node.name,
        "add": client_ip,
        "port": node.port,
        "id": node.uuid,
        "aid": 0,
        "scy": "auto",
        "net": node.transport,
        "type": "none",
        "host": "",
        "path": "",
        "tls": "",
        "sni": "",
        "alpn": "",
    }
    if node.transport == "ws":
        cfg["path"] = node.path
        cfg["host"] = node.host
    elif node.transport == "xhttp":
        cfg["path"] = node.path
        cfg["host"] = node.host
    return f"vmess://{_b64(json.dumps(cfg, separators=(',', ': ')))}"


def vless_link(node: VlessInbound, client_ip: str) -> str:
    params = f"type={node.transport}&encryption=none"
    if node.transport == "ws":
        params += f"&path={node.path}&host={node.host}"
    elif node.transport == "xhttp":
        params += f"&path={node.path}&host={node.host}"
    if node.flow:
        params += f"&flow={node.flow}"
    return f"vless://{node.uuid}@{client_ip}:{node.port}?{params}#{node.name}"


def trojan_link(node: TrojanInbound, client_ip: str) -> str:
    params = f"security=tls&type={node.transport}&allowInsecure=1"
    if node.transport == "ws":
        params += f"&path={node.path}&host={node.host}"
    elif node.transport == "xhttp":
        params += f"&path={node.path}&host={node.host}"
    return f"trojan://{node.password}@{client_ip}:{node.port}?{params}#{node.name}"


def socks5_link(node: Socks5Inbound, client_ip: str) -> str:
    return f"socks://{_b64(f'{node.user}:{node.passwd}')}@{client_ip}:{node.port}#{node.name}"


def socks5_plain(node: Socks5Inbound, client_ip: str) -> str:
    return (
        f"ip:{client_ip} 用户名:{node.user} 密码:{node.passwd} "
        f"端口:{node.port} 节点名称:{node.name}"
    )


def ss_link(node: ShadowsocksInbound, client_ip: str) -> str:
    encoded = _b64(f"{node.method}:{node.password}")
    return f"ss://{encoded}@{client_ip}:{node.port}?type={node.network}#{node.name}"


def save_links(links: List[str], path: str = "quick_link.txt", append: bool = False) -> None:
    if not links:
        return
    mode = "a" if append else "w"
    with open(path, mode, encoding="utf-8") as f:
        for link in links:
            f.write(link + "\n")
    label = "追加" if append else "写入"
    print(f"已{label} {len(links)} 条链接到 {path}")


def _publish_via_curl(path: str, api_url: str) -> str:
    """用 curl 发布；旧系统 CA 过期时回退 -k。"""
    for insecure in (False, True):
        cmd = [
            "curl", "-sS", "--connect-timeout", "15", "--max-time", "30",
            "-A", "muti-xray",
            "--data-urlencode", "content@{0}".format(path),
            "--data", "expiry_days=30",
            api_url,
        ]
        if insecure:
            cmd.insert(1, "-k")
        try:
            result = subprocess.run(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, timeout=45,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return ""
        url = (result.stdout or "").strip()
        if result.returncode == 0 and url.startswith("http"):
            if insecure:
                _safe_print("提示: 系统 CA 证书过旧，已跳过 HTTPS 校验完成发布")
            return url
    return ""


def _publish_via_urllib(path: str, api_url: str) -> str:
    """Python urllib 回退；同样在校验证书失败时降级。"""
    try:
        from urllib.request import Request, urlopen
        from urllib.parse import urlencode
        import ssl
    except ImportError:
        return ""

    try:
        with open(path, encoding="utf-8") as f:
            content = f.read()
    except OSError:
        return ""

    body = urlencode({"content": content, "expiry_days": "30"}).encode()
    contexts = [None]
    try:
        contexts.append(ssl._create_unverified_context())
    except Exception:
        pass

    for ctx in contexts:
        try:
            req = Request(api_url, data=body, method="POST")
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
            req.add_header("User-Agent", "muti-xray")
            kwargs = {"timeout": 30}
            if ctx is not None:
                kwargs["context"] = ctx
            with urlopen(req, **kwargs) as resp:
                url = resp.read().decode().strip()
            if url.startswith("http"):
                if ctx is not None:
                    _safe_print("提示: 系统 CA 证书过旧，已跳过 HTTPS 校验完成发布")
                return url
        except Exception:
            continue
    return ""


def publish_to_web(path: str = "quick_link.txt", site: str = "dpaste.com") -> None:
    if not path or not os.path.isfile(path):
        _safe_print("发布失败: 找不到链接文件 {0}".format(path))
        return

    api_url = "https://{0}/api/v2/".format(site.rstrip("/"))

    url = _publish_via_curl(path, api_url)
    if not url:
        url = _publish_via_urllib(path, api_url)

    if url:
        _safe_print("发布成功，分享链接: {0}".format(url))
        return

    # 最后尝试旧版 pastebinit（可能仍因 SSL 失败）
    pastebinit = "./common/pastebinit-1.6.2/pastebinit"
    try:
        result = subprocess.run(
            [pastebinit, "-i", path, "-b", site],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=30,
        )
        if result.returncode == 0 and result.stdout.strip():
            _safe_print("发布成功，分享链接: {0}".format(result.stdout.strip()))
            return
        err = (result.stderr or result.stdout or "").strip()
        _safe_print("发布失败: {0}".format(err or "未知错误"))
    except FileNotFoundError:
        _safe_print("发布失败: 无法访问 {0}，且 curl/urllib 均未成功".format(site))
    except subprocess.TimeoutExpired:
        _safe_print("发布超时，请检查网络连接")
    except Exception as e:
        _safe_print("发布时发生错误: {0}".format(e))

    _safe_print("本地链接仍可用: {0}".format(path))
