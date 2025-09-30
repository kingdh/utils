# -*- coding: utf-8 -*-
import re, time, pathlib, logging
from typing import Dict, Any, List, Optional, Tuple
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import base64

# ===================== 配置 =====================
API_BASE = "https://api.ilanzou.com"

# 抓包里的“设备” uuid/devCode（固定，不是账户ID）
DEVICE_UUID = "b1704921-2baa-4daa-a139-d524ea3bfb5e"

# 登录账号密码（loginName/loginPwd）
ACCOUNT = "xxxx"
PASSWORD = "xxxx"

# 下载保存目录；根下要同步的一级目录名（空 set() 表示全部）
DOWNLOAD_ROOT = r"C:\Users\jinhui\Downloads\lanzou"
ONLY_SYNC_ROOT_NAMES = {"2023", "2024", "2025"}  # set() 表示全部
# =================================================

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7",
    "Origin": "https://www.ilanzou.com",
    "Referer": "https://www.ilanzou.com/",
    "X-Requested-With": "XMLHttpRequest",
    "DNT": "1",
}

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
log = logging.getLogger("lanzou")

# ========== 前端同款加密 ==========
KEY = b"lanZouY-disk-app"  # AES-128 固定密钥

def _aes_encrypt(data: bytes) -> bytes:
    cipher = AES.new(KEY, AES.MODE_ECB)
    return cipher.encrypt(pad(data, AES.block_size))

def aes_hex(s: str) -> str:
    """AES-128-ECB + PKCS7；输出 hex（用于 timestamp）"""
    return _aes_encrypt(s.encode("utf-8")).hex()

def aes_b64_nopad(s: str) -> str:
    """AES-128-ECB + PKCS7；输出 Base64 去掉 '='（用于 downloadId/auth）"""
    b64 = base64.b64encode(_aes_encrypt(s.encode("utf-8"))).decode()
    return b64.rstrip("=")

def make_timestamp() -> str:
    # 前端逻辑：timestamp = encrypt(String(Date.now())) → hex
    return aes_hex(str(int(time.time() * 1000)))

def sanitize(name: str) -> str:
    name = re.sub(r'[\\/:*?"<>|]+', "_", name).strip().rstrip(".")
    return name or "unnamed"

def build_qs(app_token: str, extra: Dict[str, Any] = None, ts_ms: int | None = None) -> Dict[str, Any]:
    qs = {
        "uuid": DEVICE_UUID,
        "devType": "6",
        "devCode": DEVICE_UUID,
        "devModel": "chrome",
        "devVersion": "140",
        "appVersion": "",
        "timestamp":  aes_hex(str(ts_ms)) if ts_ms else make_timestamp(),
        "appToken": app_token or "",
        # "extra": "2",
    }
    if extra:
        qs.update(extra)
    return qs

# ========== 登录 & 用户 ==========
def try_login(session: requests.Session, account: str, password: str) -> Tuple[str, str]:
    url = f"{API_BASE}/unproved/login"
    params = build_qs(app_token="")
    body = {"loginName": account, "loginPwd": password}
    r = session.post(url, headers={**HEADERS, "Content-Type": "application/json"},
                     params=params, json=body, timeout=30)
    data = r.json()
    if data.get("code") != 200:
        raise RuntimeError(f"登录失败：{data}")
    app_token = data.get("appToken") or (data.get("data") or {}).get("appToken")
    account_uuid = (data.get("data") or {}).get("uuid", "")
    if not app_token:
        raise RuntimeError(f"登录未返回 appToken：{data}")
    log.info(f"[LOGIN] 成功，uuid={account_uuid}")
    return str(app_token), str(account_uuid)

def fetch_user_id(session: requests.Session, app_token: str) -> int:
    url = f"{API_BASE}/proved/user/account/map"
    r = session.get(url, headers=HEADERS, params=build_qs(app_token), timeout=30)
    data = r.json()
    if data.get("code") != 200 or not data.get("map"):
        raise RuntimeError(f"获取 userId 失败：{data}")
    return int(data["map"]["userId"])

# ========== 列目录 ==========
def list_folder(session, app_token, folder_id: int, offset=1, limit=60):
    url = f"{API_BASE}/proved/record/file/list"
    params = build_qs(app_token, {"offset": str(offset), "limit": str(limit), "folderId": str(folder_id), "type": "0"})
    r = session.get(url, headers=HEADERS, params=params, timeout=30)
    data = r.json()
    if data.get("code") != 200:
        raise RuntimeError(f"列目录失败: {data}")
    return int(data.get("total", 0)), data.get("list", [])

def iter_all(session, app_token, folder_id: int) -> List[Dict[str, Any]]:
    out, offset, limit = [], 1, 60
    while True:
        total, lst = list_folder(session, app_token, folder_id, offset, limit)
        out.extend(lst or [])
        pages = (total + limit - 1) // limit if limit else 1
        if offset >= pages or not lst:
            break
        offset += 1
    return out

def is_folder(it) -> bool:
    return int(it.get("fileType", 0)) == 2

def item_name(it) -> str:
    return (it.get("folderName") or it.get("fileName") or "").strip()

def item_id(it) -> int:
    return int(it["folderId"] if is_folder(it) else it["fileId"])

# ========== 直链 ==========.
def _aes_hex(s: str) -> str:
    cipher = AES.new(KEY, AES.MODE_ECB)
    return cipher.encrypt(pad(s.encode("utf-8"), AES.block_size)).hex()
def make_download_id(file_id: int, user_id: int) -> str:
    return _aes_hex(f"{file_id}|{user_id}")

def make_auth(file_id: int, ts_ms: int) -> str:
    return _aes_hex(f"{file_id}|{str(ts_ms)}")

def get_direct_url(session, app_token: str, download_id: str, auth: str, ts_ms: int | None = None) -> str:
    url = f"{API_BASE}/unproved/file/redirect"
    params = build_qs(app_token, {"enable": "1", "downloadId": download_id, "auth": auth}, ts_ms)
    req = requests.PreparedRequest()
    req.prepare_url(url, params)
    log.info(f"[REQ URL] {req.url}")
    r = session.get(url, headers=HEADERS, params=params, allow_redirects=False, timeout=30)
    if r.status_code not in (301, 302):
        raise RuntimeError(f"未拿到302：HTTP {r.status_code} {r.text[:200]}")
    loc = r.headers.get("Location") or r.headers.get("location")
    if not loc:
        raise RuntimeError("302无Location")
    return loc

# ========== 下载 ==========
CHUNK = 1024 * 256

def human(n: int) -> str:
    for u in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024:
            return f"{n:.1f}{u}"
        n /= 1024
    return f"{n:.1f}PB"

def download_file(session, direct_url: str, dst: pathlib.Path, hint_size: Optional[int], max_retries: int = 2):
    """
    权威大小 = 响应头里的总长度(Content-Length 或 Content-Range 总长)。
    如果拿不到总长，则退回 hint_size，并允许 ≤4KB 容差。
    支持断点续传；若不符重试一次整文件。
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    attempt = 0
    while attempt <= max_retries:
        attempt += 1

        headers = {"User-Agent": HEADERS["User-Agent"], "Referer": HEADERS["Referer"]}
        mode = "wb"
        start = 0
        if dst.exists():
            start = dst.stat().st_size
        if start > 0:
            headers["Range"] = f"bytes={start}-"
            mode = "ab"

        with session.get(direct_url, headers=headers, stream=True, timeout=180) as r:
            # 200: 全量；206: 续传
            if r.status_code not in (200, 206):
                raise RuntimeError(f"直链下载失败 HTTP {r.status_code}")

            # 解析服务端“总大小”
            total_bytes = None
            if r.status_code == 200:
                cl = r.headers.get("Content-Length")
                if cl and cl.isdigit():
                    total_bytes = int(cl)
            else:  # 206
                cr = r.headers.get("Content-Range")  # bytes 123-456/789
                if cr and "/" in cr:
                    try:
                        total_bytes = int(cr.split("/")[-1])
                    except Exception:
                        total_bytes = None

            with open(dst, mode) as f:
                for chunk in r.iter_content(1024 * 256):
                    if chunk:
                        f.write(chunk)

        actual = dst.stat().st_size
        # 优先用权威 total_bytes 校验；否则退回 hint_size；两者都允许 ≤4KB 容差
        if total_bytes is not None:
            if actual == total_bytes or abs(actual - total_bytes) <= 4096:
                return
        elif hint_size is not None:
            if abs(actual - hint_size) <= 4096:
                return
        else:
            # 没有任何期望信息，只要下载完成就通过
            return

        # 到这里说明不在容差内：重试（整文件重下）
        if attempt <= max_retries:
            try:
                dst.unlink(missing_ok=True)
            except Exception:
                pass
            time.sleep(1.0)
            continue

        raise RuntimeError(f"文件大小不符: {actual} vs {(total_bytes or hint_size or -1)}")


# ========== 递归同步 ==========
def sync_folder(session, app_token: str, user_id: int, folder_id: int, local_dir: pathlib.Path):
    """
    遍历并同步某个文件夹到本地目录。
    - 子目录递归调用
    - 文件用新的 download_file 校验逻辑（支持容差）
    """
    local_dir.mkdir(parents=True, exist_ok=True)
    log.info(f"[DIR] {local_dir} (id={folder_id})")
    items = iter_all(session, app_token, folder_id)
    folders = [it for it in items if is_folder(it)]
    files   = [it for it in items if not is_folder(it)]

    # 先处理子目录
    for it in folders:
        name = sanitize(item_name(it))
        sub_id = item_id(it)
        try:
            sync_folder(session, app_token, user_id, sub_id, local_dir / name)
        except Exception as e:
            log.error(f"[DIR-ERR] {name} ({sub_id}): {e}")

    # 再处理文件
    for it in files:
        name = sanitize(item_name(it))
        fid  = item_id(it)

        # 蓝奏返回的 fileSize 是 KB 值，可能四舍五入，不能当绝对标准
        size_kb = it.get("fileSize")
        hint_bytes = (
            int(size_kb) * 1024
            if (isinstance(size_kb, int) or (isinstance(size_kb, str) and size_kb.isdigit()))
            else None
        )

        dst = local_dir / name
        # 这里不再用“expected 精确相等”来跳过，而是靠 download_file 的容差判断
        if dst.exists() and hint_bytes and abs(dst.stat().st_size - hint_bytes) <= 4096:
            log.info(f"[SKIP] 已存在且大小匹配：{dst}")
            continue

        try:
            ts_ms = int(time.time() * 1000)
            did  = make_download_id(fid, user_id)
            auth = make_auth(fid, ts_ms)
            direct = get_direct_url(session, app_token, did, auth, ts_ms)
            log.info(f"[GET] {name} -> {direct}")
            download_file(session, direct, dst, hint_bytes)
            log.info(f"[OK ] {dst} ({human(dst.stat().st_size)})")
        except Exception as e:
            log.error(
                f"[FAIL] name={name}, fileType={it.get('fileType')}, "
                f"folderId={it.get('folderId')}, fileId={it.get('fileId')} -> {e}"
            )


# ========== 入口 ==========
def main():
    base = pathlib.Path(DOWNLOAD_ROOT); base.mkdir(parents=True, exist_ok=True)
    with requests.Session() as s:
        app_token, account_uuid = try_login(s, ACCOUNT, PASSWORD)
        user_id = fetch_user_id(s, app_token)

        root_items = iter_all(s, app_token, folder_id=0)
        targets = [it for it in root_items if is_folder(it) and (not ONLY_SYNC_ROOT_NAMES or item_name(it) in ONLY_SYNC_ROOT_NAMES)]
        if not targets:
            log.warning("根目录下未找到匹配的目录")
        for it in targets:
            name = sanitize(item_name(it)); fid = item_id(it)
            sync_folder(s, app_token, user_id, fid, base / name)

if __name__ == "__main__":
    main()
