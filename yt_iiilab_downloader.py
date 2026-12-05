import os
import re
import sys
import time
import json
import base64
import shutil
import hashlib
import threading
import subprocess
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
from requests.adapters import HTTPAdapter

# ==================== 核心配置与逆向密钥 ====================
API_URL = "https://webapi.iiilab.com/api/web/extract"

# 从 app-B-7v64m7.js 中提取的 Base64 密钥数组 aC
AC_KEYS_B64 = ["SlNuSEtRZlA=", "MUlseklRenM="]
KEY_0 = base64.b64decode(AC_KEYS_B64[0]).decode("utf-8")  # "JSnHKQfP"
KEY_1 = base64.b64decode(AC_KEYS_B64[1]).decode("utf-8")  # "1IlzIQzs"

# 你抓包验证过的基准样本（用于自动校准签名公式）
SAMPLE_URL = "https://www.youtube.com/watch?v=46h5AJ9cTwY"
SAMPLE_SITE = "youtube"
SAMPLE_TS = "1794313213"
SAMPLE_FOOTER = "1d6c098234ce5e1f881880487b9514b5"

# 多线程分块下载参数
MAX_WORKERS = 8               # 默认并发线程数
CHUNK_SIZE = 2 * 1024 * 1024  # 每个分片 2MB (绕过 googlevideo 限速)
MAX_RETRIES = 4               # 单分片失败重试次数
# ==========================================================


def build_signature_candidates(url, site, ts):
    """
    根据 app-B-7v64m7.js 中的 aC 数组生成候选签名组合
    """
    k0, k1 = KEY_0, KEY_1
    salts = [
        k0 + k1,                 # JSnHKQfP1IlzIQzs
        k1 + k0,                 # 1IlzIQzsJSnHKQfP
        f"{k0}_{k1}",
        f"{k1}_{k0}",
        k0,
        k1,
        "2HT8gjE3xL"
    ]
    candidates = {}
    for s in salts:
        candidates[f"url+site+ts+salt({s})"] = f"{url}{site}{ts}{s}"
        candidates[f"url+ts+salt({s})"] = f"{url}{ts}{s}"
        candidates[f"site+url+ts+salt({s})"] = f"{site}{url}{ts}{s}"
        candidates[f"ts+url+site+salt({s})"] = f"{ts}{url}{site}{s}"
        candidates[f"url|site|ts|salt({s})"] = f"{url}|{site}|{ts}|{s}"
        candidates[f"/api/web/extract+ts+salt({s})"] = f"/api/web/extract{ts}{s}"
    return candidates


# 全局缓存已校准的签名生成函数
_CALIBRATED_SIGN_FUNC = None


def generate_dynamic_headers(target_url, site="youtube"):
    """
    自动校准并生成动态 g-timestamp 与 g-footer 标头
    """
    global _CALIBRATED_SIGN_FUNC

    # 首次运行时，利用抓包样本自动校验哪种拼接顺序匹配 SAMPLE_FOOTER
    if _CALIBRATED_SIGN_FUNC is None:
        cands = build_signature_candidates(SAMPLE_URL, SAMPLE_SITE, SAMPLE_TS)
        for name, raw in cands.items():
            if hashlib.md5(raw.encode("utf-8")).hexdigest() == SAMPLE_FOOTER:
                print(f"[+] 成功从 JS 密钥校准签名算法: {name}")
                # 绑定对应的生成逻辑
                def make_func(rule_name):
                    def _sign(u, st, t):
                        return hashlib.md5(build_signature_candidates(u, st, t)[rule_name].encode("utf-8")).hexdigest()
                    return _sign
                _CALIBRATED_SIGN_FUNC = make_func(name)
                break

        # 若未命中样本，默认使用 JS 中 aC[0] + aC[1] 标准拼接：MD5(url + site + ts + JSnHKQfP1IlzIQzs)
        if _CALIBRATED_SIGN_FUNC is None:
            def _default_sign(u, st, t):
                raw = f"{u}{st}{t}{KEY_0}{KEY_1}"
                return hashlib.md5(raw.encode("utf-8")).hexdigest()
            _CALIBRATED_SIGN_FUNC = _default_sign

    # 注意：观察你抓包的 timestamp = 1794313213 (10位秒级时间戳，可能加了固定偏移或当前秒数)
    ts = str(int(time.time()))
    footer = _CALIBRATED_SIGN_FUNC(target_url, site, ts)

    return {
        "accept": "application/json, text/plain, */*",
        "content-type": "application/json",
        "dnt": "1",
        "g-footer": footer,
        "g-timestamp": ts,
        "origin": "https://youtube.iiilab.com",
        "referer": "https://youtube.iiilab.com/",
        "sec-ch-ua": '"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"
    }


def extract_video_info(video_url, session):
    """
    请求 API 解析视频，若默认盐值顺序返回 422，自动轮询 aC 数组的其他组合顺序
    """
    payload = {"url": video_url, "site": "youtube"}
    headers = generate_dynamic_headers(video_url, "youtube")

    print(f"[*] 正在请求 API 解析: {video_url} ...")
    resp = session.post(API_URL, json=payload, headers=headers, timeout=20)

    # 如果返回 422，自动尝试 aC 密钥的其他组合顺序 (如 KEY_1 + KEY_0 或仅 url + ts + salt)
    if resp.status_code == 422:
        ts = str(int(time.time()))
        fallback_Raws = [
            f"{video_url}youtube{ts}{KEY_1}{KEY_0}",
            f"{video_url}{ts}{KEY_0}{KEY_1}",
            f"{video_url}{ts}{KEY_1}{KEY_0}",
            f"{video_url}youtube{ts}{KEY_0}",
            f"{video_url}youtube{ts}{KEY_1}",
        ]
        for idx, raw in enumerate(fallback_Raws, 1):
            headers["g-timestamp"] = ts
            headers["g-footer"] = hashlib.md5(raw.encode("utf-8")).hexdigest()
            resp = session.post(API_URL, json=payload, headers=headers, timeout=15)
            if resp.status_code == 200:
                print(f"[+] 备用密钥组合 #{idx} 验证通过！")
                break

    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code} 响应内容: {resp.text}")

    data = resp.json()
    if "medias" not in data:
        raise ValueError(f"API 业务报错: {json.dumps(data, ensure_ascii=False)}")
    return data


def get_system_proxies():
    """自动检测系统代理 (Windows 注册表 / 环境变量)"""
    proxies = urllib.request.getproxies()
    if not proxies:
        for k in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
            if os.environ.get(k):
                proxies[k.split('_')[0].lower()] = os.environ.get(k)

    formatted_proxies = {}
    if 'http' in proxies:
        formatted_proxies['http'] = proxies['http']
    if 'https' in proxies:
        https_proxy = proxies['https']
        if https_proxy.startswith('https://127.0.0.1') or https_proxy.startswith('https://localhost'):
            https_proxy = 'http://' + https_proxy[len('https://'):]
        formatted_proxies['https'] = https_proxy
    elif 'http' in formatted_proxies:
        formatted_proxies['https'] = formatted_proxies['http']

    return formatted_proxies


def check_ffmpeg():
    """检测 FFmpeg：支持 PyInstaller 内嵌目录、同级目录及系统 PATH"""
    if hasattr(sys, '_MEIPASS'):
        bundled = os.path.join(sys._MEIPASS, "ffmpeg.exe" if os.name == "nt" else "ffmpeg")
        if os.path.exists(bundled):
            return bundled

    base_dir = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, 'frozen', False) else __file__))
    local_ffmpeg = os.path.join(base_dir, "ffmpeg.exe" if os.name == "nt" else "ffmpeg")
    if os.path.exists(local_ffmpeg):
        return local_ffmpeg

    return shutil.which("ffmpeg")


def sanitize_filename(name):
    return re.sub(r'[\\/*?:"<>|]', "_", name).strip()


def get_remote_filesize(url, session, dl_headers):
    """通过 Range 探测远程流媒体总字节大小"""
    probe_headers = dl_headers.copy()
    probe_headers["Range"] = "bytes=0-0"
    resp = session.get(url, headers=probe_headers, stream=True, timeout=15)
    if resp.status_code == 403:
        raise PermissionError("下载返回 403 Forbidden！请确认系统代理已开启海外路由。")

    content_range = resp.headers.get("Content-Range", "")
    if "/" in content_range:
        return int(content_range.split("/")[-1])
    return int(resp.headers.get("Content-Length", 0))


def download_chunk(session, url, start, end, filepath, file_lock, dl_headers, progress_cb):
    """下载单个 2MB 分片并随机偏移写入磁盘"""
    headers = dl_headers.copy()
    headers["Range"] = f"bytes={start}-{end}"

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            with session.get(url, headers=headers, stream=True, timeout=25) as r:
                r.raise_for_status()
                buf = bytearray()
                for part in r.iter_content(chunk_size=65536):
                    if part:
                        buf.extend(part)
                        progress_cb(len(part))

                with file_lock:
                    with open(filepath, "r+b") as f:
                        f.seek(start)
                        f.write(buf)
                return True
        except Exception as e:
            if attempt == MAX_RETRIES:
                raise RuntimeError(f"分片 {start}-{end} 下载失败: {e}")
            time.sleep(1.2 * attempt)


def multithread_download(url, filepath, session, known_size=0, desc="文件", workers=MAX_WORKERS):
    """多线程 Range 分块并发下载"""
    dl_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
        "Referer": "https://www.youtube.com/"
    }

    adapter = HTTPAdapter(pool_connections=workers + 4, pool_maxsize=workers + 4)
    session.mount("https://", adapter)
    session.mount("http://", adapter)

    # 优先从 URL 的 clen 参数或 JSON 的 filesize 获取大小
    if not known_size:
        m_clen = re.search(r"[?&]clen=(\d+)", url)
        if m_clen:
            known_size = int(m_clen.group(1))

    total_size = known_size or get_remote_filesize(url, session, dl_headers)

    if total_size <= 0:
        print(f"[!] 未获取到分片大小，回退单线程下载 {desc}...")
        with session.get(url, headers=dl_headers, stream=True, timeout=30) as r:
            r.raise_for_status()
            with open(filepath, "wb") as f:
                for chunk in r.iter_content(chunk_size=262144):
                    if chunk:
                        f.write(chunk)
        print(f"\n[+] {desc} 下载完成！")
        return

    with open(filepath, "wb") as f:
        f.truncate(total_size)

    ranges = [
        (start, min(start + CHUNK_SIZE - 1, total_size - 1))
        for start in range(0, total_size, CHUNK_SIZE)
    ]

    print(f"[*] 启动多线程下载 {desc} ({workers} 线程 | {len(ranges)} 分片 | {total_size / (1024*1024):.2f} MB)")

    downloaded_bytes = 0
    progress_lock = threading.Lock()
    file_lock = threading.Lock()
    start_time = time.time()

    def update_progress(n):
        nonlocal downloaded_bytes
        with progress_lock:
            downloaded_bytes += n
            elapsed = max(time.time() - start_time, 0.001)
            speed = (downloaded_bytes / (1024 * 1024)) / elapsed
            percent = downloaded_bytes * 100 / total_size
            sys.stdout.write(
                f"\r    进度: {percent:5.1f}% | {downloaded_bytes/(1024*1024):6.2f}/{total_size/(1024*1024):6.2f} MB | 速度: {speed:5.2f} MB/s "
            )
            sys.stdout.flush()

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(download_chunk, session, url, s, e, filepath, file_lock, dl_headers, update_progress)
            for s, e in ranges
        ]
        for future in as_completed(futures):
            future.result()

    print(f"\n[+] {desc} 下载完成！耗时: {time.time() - start_time:.1f} 秒")


def merge_media(ffmpeg_path, video_path, audio_path, output_path):
    """FFmpeg 音视频无损混流"""
    print("[*] 正在调用 FFmpeg 合并音视频...")
    cmd = [
        ffmpeg_path, "-y",
        "-i", video_path,
        "-i", audio_path,
        "-c:v", "copy",
        "-c:a", "aac",
        "-b:a", "192k",
        output_path
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="ignore")
    if proc.returncode != 0:
        print(f"[!] FFmpeg 合并失败:\n{proc.stderr}")
        return False
    print(f"[+] 合并完成: {os.path.abspath(output_path)}")
    return True


def main():
    print("=" * 68)
    print("   YouTube 多线程分块下载器 v0.9 beta")
    print("=" * 68)

    proxies = get_system_proxies()
    session = requests.Session()
    if proxies:
        print(f"[+] 自动启用系统代理: {proxies}")
        session.proxies.update(proxies)
    else:
        print("[!] 未检测到系统代理，将直连请求。")

    ffmpeg_path = check_ffmpeg()
    if ffmpeg_path:
        print(f"[+] 检测到 FFmpeg: {ffmpeg_path}")
    else:
        print("[!] 未检测到 FFmpeg，高画质分离流将仅保存原始音视频文件。")

    default_url = "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
    video_url = input(f"\n请输入 YouTube 视频链接 [默认 {default_url}]: ").strip() or default_url

    try:
        data = extract_video_info(video_url, session)
    except Exception as e:
        print(f"\n[✗] 解析数据失败: {e}")
        input("\n按回车键退出...")
        return

    title = sanitize_filename(data.get("title", f"youtube_{int(time.time())}"))
    print(f"\n[+] 视频标题: {title}")

    medias = data.get("medias", [])
    video_media = next((m for m in medias if m.get("media_type") == "video"), None)
    standalone_audio = next((m for m in medias if m.get("media_type") == "audio"), None)

    variants = (video_media.get("variants") or video_media.get("formats") or []) if video_media else []
    if not variants:
        print("[✗] 未找到可用的视频流！")
        input("\n按回车键退出...")
        return

    print("\n------------------------ 可用画质列表 ------------------------")
    for idx, v in enumerate(variants):
        q_label = v.get("quality_label", f"{v.get('quality')}p")
        v_ext = v.get("video_ext", "mp4")
        v_codec = v.get("video_codec", "unknown")
        v_size = v.get("video_filesize", 0) / (1024 * 1024)
        has_audio = bool(v.get("audio_url"))
        note = "✅ 单文件含音频" if not has_audio else f"🔧 音画分离 (关联音轨: {v.get('language_name', '默认')})"
        print(f"  [{idx}] {q_label:<6} | {v_ext:<4} ({v_codec:<4}) | {v_size:6.2f} MB | {note}")
    print("--------------------------------------------------------------")

    choice = input(f"请选择画质序号 [0-{len(variants)-1}，默认 0]: ").strip()
    selected_idx = int(choice) if choice.isdigit() and 0 <= int(choice) < len(variants) else 0
    selected = variants[selected_idx]

    t_input = input(f"请输入并发下载线程数 [默认 {MAX_WORKERS}]: ").strip()
    workers = int(t_input) if t_input.isdigit() and 1 <= int(t_input) <= 32 else MAX_WORKERS

    q_label = selected.get("quality_label", "video")
    v_url = selected.get("video_url")
    v_ext = selected.get("video_ext", "mp4")
    v_size = selected.get("video_filesize", 0)

    a_url = selected.get("audio_url")
    a_ext = selected.get("audio_ext", "m4a")
    a_size = selected.get("audio_filesize", 0)

    if not a_url:
        out_file = f"{title}_{q_label}.{v_ext}"
        try:
            multithread_download(v_url, out_file, session, known_size=v_size, desc=f"{q_label} 视频", workers=workers)
            print(f"\n[🎉] 下载完成: {os.path.abspath(out_file)}")
        except Exception as e:
            print(f"\n[✗] 下载失败: {e}")
    else:
        if standalone_audio and standalone_audio.get("resource_url"):
            print("\n[?] 音轨选择:")
            print(f"    1. 当前画质默认关联音轨 ({selected.get('language_name', '未知')} - {a_ext})")
            print("    2. 独立原声音轨 (medias[1] 中文/原声轨 - opus/webm)")
            if (input("请选择音轨 [默认 2]: ").strip() or "2") == "2":
                a_url = standalone_audio["resource_url"]
                a_ext = "weba"
                a_size = 0  # 交给 multithread_download 自动从 URL clen= 提取

        temp_video = f"{title}_{q_label}_video.{v_ext}"
        temp_audio = f"{title}_{q_label}_audio.{a_ext}"
        final_output = f"{title}_{q_label}.mp4"

        try:
            multithread_download(v_url, temp_video, session, known_size=v_size, desc=f"{q_label} 视频流", workers=workers)
            multithread_download(a_url, temp_audio, session, known_size=a_size, desc="音频流", workers=workers)

            if ffmpeg_path:
                if input("\n是否使用 FFmpeg 合并为 MP4？(Y/n) [默认 Y]: ").strip().lower() != 'n':
                    if merge_media(ffmpeg_path, temp_video, temp_audio, final_output):
                        if input("是否删除临时分离文件？(Y/n) [默认 Y]: ").strip().lower() != 'n':
                            os.remove(temp_video)
                            os.remove(temp_audio)
                            print("[+] 临时文件已清理。")
        except Exception as e:
            print(f"\n[✗] 下载或合并出错: {e}")

    input("\n按回车键退出...")


if __name__ == "__main__":
    main()