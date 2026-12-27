#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网文件互传工具 - 支持跨子网/WiFi-有线混合网络
功能：UDP广播发现主机 + 手动IP直连 + HTTP Web界面 + TCP文件传输 + 共享目录下载
用法：python main.py [端口偏移，默认0]
      偏移0 -> Web:8080, TCP:8081, UDP:8082
      偏移1 -> Web:8083, TCP:8084, UDP:8085
"""

import os, sys, json, time, socket, struct, threading, hashlib, re, subprocess, platform
import html, hmac, secrets, tempfile, zipfile
from urllib.parse import quote, unquote
from http.server import HTTPServer, BaseHTTPRequestHandler
import socketserver
import errno
import shutil
from collections import OrderedDict
from email.message import Message
from email.parser import BytesHeaderParser
from email import policy
from weakref import WeakValueDictionary

# ============ 配置 ============
HOSTNAME = socket.gethostname()
DEVICE_ID = hashlib.md5(f"{HOSTNAME}-{os.getpid()}".encode()).hexdigest()[:8]
BASE_PORT = 8085
PORT_OFFSET = int(sys.argv[1]) if __name__ == '__main__' and len(sys.argv) > 1 else 0
WEB_PORT = BASE_PORT + PORT_OFFSET * 3       # HTTP Web 界面
TCP_PORT = BASE_PORT + PORT_OFFSET * 3 + 1   # TCP 文件传输
UDP_PORT = BASE_PORT + PORT_OFFSET * 3 + 2   # UDP 发现广播
DISCOVERY_INTERVAL = 3
RECV_DIR = './received'      # 接收目录（别人发给我的文件）
SHARE_DIR = './shared'       # 共享目录（别人可以从这里下载）
CHUNK_SIZE = 65536

os.makedirs(RECV_DIR, exist_ok=True)
os.makedirs(SHARE_DIR, exist_ok=True)

# ============ 传输密码 ============
# 默认为空（不校验）。设置后：
#   - 其他机器通过 TCP 向本机发送文件时必须提供正确密码；
#   - 其他机器访问本页上传文件、下载共享目录文件时必须提供正确密码；
#   - 本机（127.0.0.1 或本机网卡 IP）访问不受限制。
PASSWORD_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.localsend_password')

def load_transfer_password():
    try:
        with open(PASSWORD_FILE, 'r', encoding='utf-8') as f:
            return f.read().strip()
    except OSError:
        return ''

def save_transfer_password(password):
    with open(PASSWORD_FILE, 'w', encoding='utf-8') as f:
        f.write(password)
    try:
        os.chmod(PASSWORD_FILE, 0o600)
    except OSError:
        pass

TRANSFER_PASSWORD = load_transfer_password()

def password_matches(supplied, expected):
    try:
        return hmac.compare_digest(str(supplied).encode('utf-8'),
                                   str(expected).encode('utf-8'))
    except Exception:
        return False

# ============ 文件 SHA-256（带缓存） ============
# 共享目录里的文件可能很大，哈希结果按 (路径, 大小, 修改时间) 缓存，
# 并限制同时计算的线程数，避免多个文件同时哈希把 CPU 占满。
sha_cache = OrderedDict()      # abspath -> (size, mtime_ns, hexdigest)
sha_cache_lock = threading.Lock()
sha_path_locks = WeakValueDictionary()  # abspath -> Lock，避免同一文件重复计算
sha_path_locks_lock = threading.Lock()
sha_slots = threading.BoundedSemaphore(2)

def sha_cache_get(filepath):
    """命中缓存则返回 sha256，否则返回 None"""
    try:
        st = os.stat(filepath)
    except OSError:
        return None
    with sha_cache_lock:
        hit = sha_cache.get(filepath)
        if hit:
            sha_cache.move_to_end(filepath)
    if hit and hit[0] == st.st_size and hit[1] == st.st_mtime_ns:
        return hit[2]
    return None

def sha_path_lock(filepath):
    with sha_path_locks_lock:
        lock = sha_path_locks.get(filepath)
        if lock is None:
            lock = sha_path_locks[filepath] = threading.Lock()
        return lock

def sha256_of_file(filepath, block_size=1024 * 1024):
    """计算文件 sha256（带缓存）；文件不存在或不可读时返回 None"""
    cached = sha_cache_get(filepath)
    if cached is not None:
        return cached
    with sha_path_lock(filepath):
        # 拿到文件锁后再查一次，可能已被其他请求算好
        cached = sha_cache_get(filepath)
        if cached is not None:
            return cached
        try:
            before = os.stat(filepath)
            digest = hashlib.sha256()
            with sha_slots:
                with open(filepath, 'rb') as f:
                    while True:
                        chunk = f.read(block_size)
                        if not chunk:
                            break
                        digest.update(chunk)
            after = os.stat(filepath)
        except OSError:
            return None
        result = digest.hexdigest()
        # 文件在计算过程中被修改则不写入缓存，下次重新计算
        if (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns):
            with sha_cache_lock:
                sha_cache[filepath] = (after.st_size, after.st_mtime_ns, result)
                sha_cache.move_to_end(filepath)
                if len(sha_cache) > 4096:
                    sha_cache.popitem(last=False)
        return result

# ============ 网络工具 ============
def get_all_ips():
    """获取本机所有网卡的IP地址"""
    ips = []
    try:
        hostname = socket.gethostname()
        ips.append(socket.gethostbyname(hostname))
    except:
        pass

    try:
        import netifaces
        for interface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(interface)
            if netifaces.AF_INET in addrs:
                for addr_info in addrs[netifaces.AF_INET]:
                    ip = addr_info.get('addr')
                    if ip and ip != '127.0.0.1':
                        ips.append(ip)
    except ImportError:
        try:
            if platform.system() == 'Windows':
                result = subprocess.run(['ipconfig'], capture_output=True, text=True)
                ips_found = re.findall(r'IPv4.*?[:\s]+(\d+\.\d+\.\d+\.\d+)', result.stdout)
                ips.extend([ip for ip in ips_found if ip != '127.0.0.1'])
            else:
                result = subprocess.run(['ip', '-4', 'addr', 'show'], capture_output=True, text=True)
                ips_found = re.findall(r'inet\s+(\d+\.\d+\.\d+\.\d+)', result.stdout)
                ips.extend([ip for ip in ips_found if not ip.startswith('127.')])
        except:
            pass

    seen = set()
    unique_ips = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            unique_ips.append(ip)
    return unique_ips

def get_lan_ip():
    """获取最佳局域网IP"""
    all_ips = get_all_ips()
    for ip in all_ips:
        if ip != '127.0.0.1':
            return ip
    return '127.0.0.1'

MY_IP = get_lan_ip()
ALL_IPS = get_all_ips()

# ============ 主机发现 (UDP) ============
peers = {}
peers_lock = threading.Lock()

def discovery_sender():
    """每3秒广播一次自己的存在（从所有网卡发送）"""
    socks = []
    for ip in ALL_IPS:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((ip, 0))
            except:
                pass
            sock.settimeout(1)
            socks.append(sock)
        except:
            pass

    if not socks:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.settimeout(1)
            socks.append(sock)
        except:
            return

    while True:
        msg = json.dumps({
            "type": "hello",
            "id": DEVICE_ID,
            "name": HOSTNAME,
            "ip": MY_IP,
            "all_ips": ALL_IPS,
            "tcp_port": TCP_PORT,
            "web_port": WEB_PORT,
        }).encode('utf-8')

        broadcast_addrs = []
        for ip in ALL_IPS:
            parts = ip.split('.')
            if len(parts) == 4:
                broadcast_addrs.append(f"{parts[0]}.{parts[1]}.{parts[2]}.255")
        broadcast_addrs.append('<broadcast>')
        broadcast_addrs.append('255.255.255.255')

        for sock in socks:
            for addr in broadcast_addrs:
                try:
                    sock.sendto(msg, (addr, UDP_PORT))
                except:
                    pass

        time.sleep(DISCOVERY_INTERVAL)

def discovery_listener():
    """监听其他主机的心跳"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except:
        pass
    sock.bind(('', UDP_PORT))

    while True:
        try:
            data, addr = sock.recvfrom(2048)
            msg = json.loads(data.decode('utf-8'))
            if msg.get("type") == "hello" and msg.get("id") != DEVICE_ID:
                peer_ips = msg.get("all_ips", [msg.get("ip", addr[0])])
                best_ip = msg.get("ip", addr[0])

                with peers_lock:
                    peers[msg["id"]] = {
                        "ip": best_ip,
                        "all_ips": peer_ips,
                        "name": msg["name"],
                        "tcp_port": msg["tcp_port"],
                        "web_port": msg["web_port"],
                        "last_seen": time.time(),
                        "manual": False,
                    }
        except Exception:
            pass

def peer_cleanup():
    """清理超过15秒未响应的主机（手动添加的不清理）"""
    while True:
        time.sleep(5)
        now = time.time()
        with peers_lock:
            dead = [k for k, v in peers.items() if not v.get("manual") and now - v["last_seen"] > 15]
            for k in dead:
                del peers[k]

# ============ TCP 文件传输 ============
def tcp_receiver():
    """监听 TCP 端口，接收文件"""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('', TCP_PORT))
    server.listen(5)
    print(f"[TCP] 文件接收服务启动于端口 {TCP_PORT}")
    while True:
        conn, addr = server.accept()
        threading.Thread(target=handle_file_receive, args=(conn, addr), daemon=True).start()

def recv_exact(sock, size):
    """从 socket 精确读取 size 字节，连接提前关闭时返回 None"""
    buf = b''
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf

def handle_file_receive(conn, addr):
    """处理单个文件接收"""
    try:
        # 握手：先验证对方提供的传输密码
        raw_len = recv_exact(conn, 4)
        if raw_len is None:
            return
        pwd_len = struct.unpack('!I', raw_len)[0]
        supplied = ''
        if pwd_len:
            raw_pwd = recv_exact(conn, pwd_len)
            if raw_pwd is None:
                return
            try:
                supplied = raw_pwd.decode('utf-8')
            except Exception:
                supplied = raw_pwd.decode('latin-1')
        if TRANSFER_PASSWORD and not password_matches(supplied, TRANSFER_PASSWORD):
            conn.sendall(b'NO')
            print(f"[拒绝] 来自 {addr[0]} 的文件传输：密码错误")
            return
        conn.sendall(b'OK')

        raw_len = recv_exact(conn, 4)
        if raw_len is None:
            return
        name_len = struct.unpack('!I', raw_len)[0]
        raw_name = recv_exact(conn, name_len)
        if raw_name is None:
            return
        filename = raw_name.decode('utf-8', errors='replace')
        raw_size = recv_exact(conn, 8)
        if raw_size is None:
            return
        filesize = struct.unpack('!Q', raw_size)[0]

        safe_name = os.path.basename(filename)
        if not safe_name:
            safe_name = f"unnamed_{int(time.time())}"

        filepath = os.path.join(RECV_DIR, safe_name)
        if os.path.exists(filepath):
            name_part, ext_part = os.path.splitext(safe_name)
            counter = 1
            while os.path.exists(filepath):
                new_name = f"{name_part}_{counter}{ext_part}"
                filepath = os.path.join(RECV_DIR, new_name)
                counter += 1

        received = 0
        with open(filepath, 'wb') as f:
            while received < filesize:
                chunk = conn.recv(min(CHUNK_SIZE, filesize - received))
                if not chunk:
                    break
                f.write(chunk)
                received += len(chunk)

        actual_name = os.path.basename(filepath)
        print(f"[接收] {actual_name} ({received} bytes) from {addr[0]}")
        conn.sendall(b'OK')
    except Exception as e:
        print(f"[接收错误] {e}")
    finally:
        conn.close()

def send_file(filepath, target_ip, target_port, filename=None, password=''):
    """向目标主机发送文件（可指定对方保存时使用的文件名）"""
    if not filename:
        filename = os.path.basename(filepath)
    filename = os.path.basename(filename)
    filesize = os.path.getsize(filepath)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(30)
    try:
        sock.connect((target_ip, target_port))

        # 握手：先发送传输密码，等待对方确认
        pwd_bytes = (password or '').encode('utf-8')
        sock.sendall(struct.pack('!I', len(pwd_bytes)))
        sock.sendall(pwd_bytes)
        auth_resp = recv_exact(sock, 2)
        if auth_resp != b'OK':
            return False, "密码错误，请填写对方的传输密码"

        name_bytes = filename.encode('utf-8')
        sock.sendall(struct.pack('!I', len(name_bytes)))
        sock.sendall(name_bytes)
        sock.sendall(struct.pack('!Q', filesize))

        sent = 0
        with open(filepath, 'rb') as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                sock.sendall(chunk)
                sent += len(chunk)

        resp = recv_exact(sock, 2)
        if resp != b'OK':
            return False, "对方接收失败"
        return True, None
    except Exception as e:
        print(f"[发送错误] {e}")
        return False, "无法连接到对方，请检查IP、端口和防火墙"
    finally:
        sock.close()

def test_connectivity(ip, port, timeout=2):
    """测试到目标IP:端口的连通性"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except:
        return False

# ============ HTTP Web 服务 ============
HOST_SHARE = """
  <div class="section">
    <div class="section-title">共享本机剪贴板</div>
    <p>在下方按 ⌘V 发布文字或文件。只共享这一次粘贴的内容，直到撤回或服务重启。未设密码时，局域网访客均可获取。</p>
    <textarea id="publishPaste" style="width:100%;margin:12px 0" placeholder="点击这里，再按 ⌘V 立即共享" aria-label="粘贴并共享"></textarea>
    <button class="btn btn-secondary" id="withdrawClip">撤回共享</button>
    <span id="shareStatus" role="status"></span>
  </div>
"""

VISITOR_SHARE = """
  <div class="section">
    <div class="section-title">接收主机剪贴板</div>
    <button class="btn" id="pullClip">获取主机剪贴板</button>
    <span id="shareStatus" role="status">文字自动复制，文件直接下载，多文件打包为 ZIP</span>
    <textarea hidden readonly id="copyFallback" style="width:100%;margin-top:12px" aria-label="按 Ctrl+C 复制"></textarea>
  </div>
"""

CLIPBOARD_SECTION = """      <div style="margin-bottom:14px">
        <button class="btn" id="clipSync">同步剪贴板</button>
        <span id="clipStatus" role="status">发送文字或文件到主机，主机可用 ⌘V 粘贴</span>
        <textarea hidden id="clipPaste" aria-label="粘贴文字或文件" style="width:100%;margin-top:10px" readonly placeholder="在此按 ⌘V 或 Ctrl+V，粘贴后立即发送"></textarea>
        <progress hidden id="clipProgress" max="100" style="width:100%"></progress>
      </div>
"""

HTML_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>局域网文件互传</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f5f5f7; color: #1d1d1f; min-height: 100vh; }
  .header { background: #1d1d1f; color: #fff; padding: 16px 24px; }
  .header h1 { font-size: 18px; font-weight: 600; }
  .header .info { font-size: 12px; color: #86868b; margin-top: 4px; }
  .main { max-width: 900px; margin: 0 auto; padding: 24px; }
  .section { background: #fff; border-radius: 16px; padding: 24px; margin-bottom: 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.04); }
  .section-title { font-size: 14px; font-weight: 600; margin-bottom: 16px; color: #1d1d1f; display: flex; align-items: center; justify-content: space-between; }
  .section-title span { display: flex; align-items: center; gap: 8px; }
  .peers-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(140px, 1fr)); gap: 12px; }
  .peer-card { background: #f5f5f7; border-radius: 12px; padding: 16px; text-align: center; cursor: pointer; transition: all 0.2s; border: 2px solid transparent; position: relative; }
  .peer-card:hover { background: #e8e8ed; transform: translateY(-2px); }
  .peer-card.selected { border-color: #0071e3; background: #f0f7ff; }
  .peer-card.manual { border-color: #ff9500; background: #fff8f0; }
  .peer-avatar { width: 48px; height: 48px; border-radius: 50%; background: linear-gradient(135deg, #0071e3, #42a5f5); color: #fff; display: flex; align-items: center; justify-content: center; font-size: 20px; font-weight: 600; margin: 0 auto 8px; }
  .peer-card.manual .peer-avatar { background: linear-gradient(135deg, #ff9500, #ffcc00); }
  .peer-name { font-size: 13px; font-weight: 500; color: #1d1d1f; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .peer-ip { font-size: 11px; color: #86868b; margin-top: 2px; }
  .peer-status { position: absolute; top: 8px; right: 8px; width: 8px; height: 8px; border-radius: 50%; background: #34c759; }
  .peer-tag { position: absolute; top: 8px; left: 8px; font-size: 9px; padding: 2px 6px; border-radius: 4px; background: #0071e3; color: #fff; }
  .peer-card.manual .peer-tag { background: #ff9500; }
  .drop-zone { border: 2px dashed #d2d2d7; border-radius: 12px; padding: 40px; text-align: center; transition: all 0.2s; background: #fafafa; }
  .drop-zone.dragover { border-color: #0071e3; background: #f0f7ff; }
  .drop-zone .icon { font-size: 36px; margin-bottom: 12px; }
  .drop-zone p { color: #86868b; font-size: 14px; }
  .drop-zone .hint { font-size: 12px; color: #aeaeb2; margin-top: 8px; }
  .file-input { display: none; }
  .btn { background: #0071e3; color: #fff; border: none; padding: 10px 20px; border-radius: 10px; font-size: 14px; font-weight: 500; cursor: pointer; transition: all 0.2s; }
  .btn:hover { background: #005bb5; }
  .btn:disabled { background: #d2d2d7; cursor: not-allowed; }
  .btn-secondary { background: #f5f5f7; color: #1d1d1f; border: 1px solid #d2d2d7; }
  .btn-secondary:hover { background: #e8e8ed; }
  .btn-warning { background: #ff9500; color: #fff; }
  .btn-warning:hover { background: #e68600; }
  .progress-container { margin-top: 16px; }
  .progress-item { display: flex; align-items: center; gap: 12px; padding: 10px; background: #f5f5f7; border-radius: 10px; margin-bottom: 8px; }
  .progress-bar-bg { flex: 1; height: 6px; background: #e8e8ed; border-radius: 3px; overflow: hidden; }
  .progress-bar-fill { height: 100%; background: #0071e3; border-radius: 3px; transition: width 0.3s; width: 0%; }
  .progress-text { font-size: 12px; color: #86868b; min-width: 60px; text-align: right; }
  .progress-name { font-size: 13px; color: #1d1d1f; min-width: 120px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .progress-status { font-size: 11px; padding: 2px 8px; border-radius: 10px; }
  .status-pending { background: #fff3cd; color: #856404; }
  .status-sending { background: #cce5ff; color: #004085; }
  .status-done { background: #d4edda; color: #155724; }
  .status-error { background: #f8d7da; color: #721c24; }
  .received-list { margin-top: 12px; }
  .received-item { display: flex; align-items: center; justify-content: space-between; padding: 10px 14px; background: #f5f5f7; border-radius: 10px; margin-bottom: 6px; }
  .received-item .name { font-size: 13px; color: #1d1d1f; }
  .received-item .size { font-size: 12px; color: #86868b; }
  .empty-state { text-align: center; padding: 40px; color: #86868b; font-size: 13px; }
  .toast { position: fixed; bottom: 24px; left: 50%; transform: translateX(-50%) translateY(100px); background: #1d1d1f; color: #fff; padding: 12px 24px; border-radius: 10px; font-size: 13px; opacity: 0; transition: all 0.3s; z-index: 1000; }
  .toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
  .selected-peer-info { background: #f0f7ff; border-radius: 10px; padding: 12px 16px; margin-bottom: 16px; display: flex; align-items: center; gap: 12px; }
  .selected-peer-info .avatar { width: 32px; height: 32px; border-radius: 50%; background: #0071e3; color: #fff; display: flex; align-items: center; justify-content: center; font-size: 14px; font-weight: 600; }
  .selected-peer-info .text { font-size: 13px; color: #1d1d1f; }
  .selected-peer-info .text span { color: #0071e3; font-weight: 600; }
  .manual-add { display: flex; gap: 8px; margin-top: 12px; }
  .manual-add input { flex: 1; padding: 10px 14px; border: 1px solid #d2d2d7; border-radius: 10px; font-size: 13px; outline: none; }
  .manual-add input:focus { border-color: #0071e3; }
  .password-row { display: flex; gap: 8px; margin-top: 10px; flex-wrap: wrap; align-items: center; }
  .password-row input { flex: 1; min-width: 200px; padding: 10px 14px; border: 1px solid #d2d2d7; border-radius: 10px; font-size: 13px; outline: none; }
  .password-row input:focus { border-color: #0071e3; }
  .section .hint { font-size: 12px; color: #86868b; line-height: 1.6; }
  .network-info { background: #f5f5f7; border-radius: 10px; padding: 12px 16px; margin-bottom: 16px; font-size: 12px; color: #86868b; }
  .network-info strong { color: #1d1d1f; }
  .tabs { display: flex; gap: 4px; margin-bottom: 16px; }
  .tab { padding: 8px 16px; border-radius: 8px; font-size: 13px; cursor: pointer; border: none; background: transparent; color: #86868b; }
  .tab.active { background: #1d1d1f; color: #fff; }
  .tab-content { display: none; }
  .tab-content.active { display: block; }
  .direct-send { background: #fff8f0; border: 1px solid #ffcc80; border-radius: 12px; padding: 20px; }
  .direct-send .title { font-size: 14px; font-weight: 600; margin-bottom: 12px; color: #e65100; }
  .direct-send input { width: 100%; padding: 10px 14px; border: 1px solid #ffcc80; border-radius: 10px; font-size: 13px; margin-bottom: 8px; outline: none; }
  .direct-send input:focus { border-color: #ff9500; }
  .direct-send .hint { font-size: 12px; color: #86868b; margin-bottom: 12px; }
  .connectivity-test { font-size: 12px; margin-top: 8px; padding: 8px 12px; border-radius: 8px; }
  .connectivity-ok { background: #d4edda; color: #155724; }
  .connectivity-fail { background: #f8d7da; color: #721c24; }
  .send-to-host { background: #f0f7ff; border: 2px solid #0071e3; border-radius: 12px; padding: 20px; margin-bottom: 16px; }
  .send-to-host .title { font-size: 14px; font-weight: 600; margin-bottom: 8px; color: #0071e3; }
  .send-to-host .desc { font-size: 12px; color: #86868b; margin-bottom: 12px; }
  .send-to-host .host-info { display: flex; align-items: center; gap: 12px; background: #fff; border-radius: 10px; padding: 12px 16px; margin-bottom: 12px; }
  .send-to-host .host-avatar { width: 40px; height: 40px; border-radius: 50%; background: linear-gradient(135deg, #0071e3, #42a5f5); color: #fff; display: flex; align-items: center; justify-content: center; font-size: 18px; font-weight: 600; }
  .send-to-host .host-detail { font-size: 13px; color: #1d1d1f; }
  .send-to-host .host-detail .label { color: #86868b; font-size: 11px; }
  /* 文件下载区块样式 */
  .breadcrumb { font-size: 12px; color: #86868b; margin-bottom: 12px; padding: 8px 12px; background: #f5f5f7; border-radius: 8px; word-break: break-all; }
  .breadcrumb a { color: #0071e3; cursor: pointer; text-decoration: none; }
  .breadcrumb a:hover { text-decoration: underline; }
  .file-list { display: flex; flex-direction: column; gap: 6px; max-height: 480px; overflow-y: auto; }
  .file-item { display: flex; align-items: center; gap: 12px; padding: 10px 14px; background: #f5f5f7; border-radius: 10px; transition: background .15s; }
  .file-item:hover { background: #e8e8ed; }
  .file-item .icon { font-size: 18px; flex-shrink: 0; }
  .file-item .meta { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 2px; }
  .file-item .name { font-size: 13px; color: #1d1d1f; cursor: pointer; word-break: break-all; }
  .file-item .name:hover { color: #0071e3; }
  .file-item .hash { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; line-height: 1.4; color: #86868b; word-break: break-all; user-select: all; }
  .file-item .hash .hash-label { color: #a1a1a6; }
  .file-item .hash.pending { color: #a1a1a6; font-style: italic; }
  .file-item .size { font-size: 12px; color: #86868b; flex-shrink: 0; }
  .file-item .dl-btn { padding: 4px 14px; font-size: 12px; text-decoration: none; display: inline-block; color: #fff; }
  .file-item .actions { display: flex; gap: 6px; flex-shrink: 0; }
  .file-item .dl-btn.btn-secondary { color: #1d1d1f; }
  .file-item .dl-btn.btn-secondary:hover { background: #dcdce1; }
</style>
</head>
<body>
<div class="header">
  <h1>局域网文件互传</h1>
  <div class="info">{{MY_NAME}} | IP: {{MY_IP}} | Web: {{WEB_PORT}} | TCP: {{TCP_PORT}}</div>
</div>
<div class="main">
  <div class="network-info">
    <strong>本机所有IP:</strong> {{ALL_IPS}}<br>
    <strong>提示:</strong> WiFi和网线直连属于不同子网时，UDP广播可能无法发现对方。请使用下方「手动添加」或「直接发送」功能。
  </div>

  {{PASSWORD_SECTION}}
  {{VISITOR_SECTION}}
  {{SHARE_SECTION}}

  <!-- 发送给本机（远程设备访问此网页时使用） -->
  <div class="section">
    <div class="section-title">
      <span>发送文件给本机</span>
    </div>
    <div class="send-to-host">
      <div class="title">📤 发送文件到此主机</div>
      <div class="desc">其他设备访问此网页时，可以直接把文件发送到此主机（{{MY_NAME}}）</div>
      <div class="host-info">
        <div class="host-avatar">{{MY_NAME_CHAR}}</div>
        <div class="host-detail">
          <div>{{MY_NAME}}</div>
          <div class="label">{{MY_IP}}:{{TCP_PORT}} &middot; 接收目录: ./received/</div>
        </div>
      </div>
{{CLIPBOARD_SECTION}}
      <div class="drop-zone" id="sendToHostZone">
        <div class="icon">📁</div>
        <p>拖拽文件到此处，或 <button class="btn btn-secondary" onclick="document.getElementById('sendToHostInput').click()">选择文件</button></p>
        <div class="hint">文件将直接发送到当前主机（{{MY_NAME}}）</div>
        <input type="file" class="file-input" id="sendToHostInput" multiple onchange="handleSendToHost(this.files)">
      </div>
    </div>
    <div class="progress-container" id="hostProgressContainer"></div>
  </div>

  <div class="section">
    <div class="section-title">
      <span>在线主机</span>
      <button class="btn btn-secondary" onclick="refreshPeers()" style="padding:6px 12px;font-size:12px;">刷新</button>
    </div>
    <div class="peers-grid" id="peersGrid">
      <div class="empty-state">正在扫描局域网...</div>
    </div>
    <div class="manual-add">
      <input type="text" id="manualIP" placeholder="输入对方IP地址 (如 192.168.1.100)">
      <input type="number" id="manualPort" placeholder="TCP端口 (默认{{TCP_PORT}})" style="max-width:140px;">
      <button class="btn btn-warning" onclick="addManualPeer()">添加主机</button>
    </div>
  </div>

  <div class="section">
    <div class="tabs">
      <button class="tab active" onclick="switchTab('send')">发送文件</button>
      <button class="tab" onclick="switchTab('direct')">直接发送 (跨子网)</button>
    </div>

    <div class="tab-content active" id="tab-send">
      <div id="selectedPeerInfo" style="display:none;">
        <div class="selected-peer-info">
          <div class="avatar" id="selAvatar">A</div>
          <div class="text">发送给 <span id="selName">主机</span> (<span id="selIP">IP</span>)</div>
        </div>
      </div>
      <div class="password-row" style="margin-bottom:12px;">
        <input type="text" id="peerPassword" placeholder="对方传输密码（对方未设置可留空）">
      </div>
      <div class="drop-zone" id="dropZone">
        <div class="icon">📁</div>
        <p>拖拽文件到此处，或 <button class="btn btn-secondary" onclick="document.getElementById('fileInput').click()">选择文件</button></p>
        <div class="hint">支持多文件同时发送，最大无限制</div>
        <input type="file" class="file-input" id="fileInput" multiple onchange="handleFiles(this.files)">
      </div>
    </div>

    <div class="tab-content" id="tab-direct">
      <div class="direct-send">
        <div class="title">直接发送（无需发现对方）</div>
        <input type="text" id="directIP" placeholder="对方IP地址">
        <input type="number" id="directPort" placeholder="对方TCP端口 (默认{{TCP_PORT}})">
        <input type="text" id="directPassword" placeholder="对方传输密码（对方未设置可留空）">
        <div class="hint">输入对方IP和端口后，直接选择文件发送。适用于WiFi/有线混合网络。</div>
        <button class="btn btn-warning" onclick="testDirectConnect()">测试连通性</button>
        <div id="connectivityResult"></div>
        <div style="margin-top:12px;">
          <button class="btn" onclick="document.getElementById('directFileInput').click()">选择文件发送</button>
          <input type="file" class="file-input" id="directFileInput" multiple onchange="handleDirectFiles(this.files)">
        </div>
      </div>
    </div>

    <div class="progress-container" id="progressContainer"></div>
  </div>

  <!-- 【新增】文件下载区块 -->
  <div class="section">
    <div class="section-title">
      <span>📥 文件下载（共享目录）</span>
      <button class="btn btn-secondary" onclick="loadFiles(currentPath)" style="padding:6px 12px;font-size:12px;">刷新</button>
    </div>
    <div class="breadcrumb" id="breadcrumb"><a onclick="loadFiles('')">🏠 根目录</a></div>
    <div class="file-list" id="fileList">
      <div class="empty-state">加载中...</div>
    </div>
  </div>

  <div class="section">
    <div class="section-title">接收记录</div>
    <div class="received-list" id="receivedList">
      <div class="empty-state">暂无接收记录</div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>

<script>
let selectedPeer = null;
let currentPath = '';

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), 3000);
}

// ========== 传输密码 ==========
function visitorPasswordValue() {
  const el = document.getElementById('visitorPassword');
  return el ? el.value : '';
}

function visitorPasswordQuery() {
  const pw = visitorPasswordValue();
  return pw ? '&password=' + encodeURIComponent(pw) : '';
}

function saveVisitorPassword() {
  const el = document.getElementById('visitorPassword');
  if (!el) return;
  localStorage.setItem('localsend_visitor_password', el.value);
  showToast('密码已记住');
}

function savePassword() {
  const input = document.getElementById('localPassword');
  if (!input) return;
  fetch('/api/password', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({password: input.value})
  }).then(r => r.json()).then(data => {
    if (data.success) {
      input.value = data.password || '';
      showToast(data.password ? '传输密码已保存' : '已清空传输密码');
    } else {
      showToast(data.error || '保存失败');
    }
  }).catch(() => showToast('保存失败'));
}

function randomPassword() {
  const input = document.getElementById('localPassword');
  if (!input) return;
  fetch('/api/password', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({generate: true})
  }).then(r => r.json()).then(data => {
    if (data.success) {
      input.value = data.password || '';
      showToast('已随机生成并保存密码');
    } else {
      showToast(data.error || '生成失败');
    }
  }).catch(() => showToast('生成失败'));
}

function clearPassword() {
  const input = document.getElementById('localPassword');
  if (!input) return;
  input.value = '';
  savePassword();
}

const visitorInput = document.getElementById('visitorPassword');
if (visitorInput) {
  visitorInput.value = localStorage.getItem('localsend_visitor_password') || '';
  visitorInput.addEventListener('change', () => {
    localStorage.setItem('localsend_visitor_password', visitorInput.value);
  });
}

function switchTab(name) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
  event.target.classList.add('active');
  document.getElementById('tab-' + name).classList.add('active');
}

function refreshPeers() {
  fetch('/api/peers').then(r => r.json()).then(data => {
    const grid = document.getElementById('peersGrid');
    const entries = Object.entries(data);
    if (entries.length === 0) {
      grid.innerHTML = '<div class="empty-state">未发现其他主机<br><small>WiFi和有线网络可能属于不同子网，请使用「直接发送」或「手动添加」</small></div>';
      return;
    }
    grid.innerHTML = '';
    for (const [id, p] of entries) {
      const card = document.createElement('div');
      const isManual = p.manual;
      card.className = 'peer-card' + (selectedPeer && selectedPeer.id === id ? ' selected' : '') + (isManual ? ' manual' : '');
      card.onclick = () => selectPeer(id, p);
      card.innerHTML = `
        <div class="peer-status"></div>
        ${isManual ? '<div class="peer-tag">手动</div>' : ''}
        <div class="peer-avatar">${p.name.charAt(0).toUpperCase()}</div>
        <div class="peer-name">${p.name}</div>
        <div class="peer-ip">${p.ip}:${p.tcp_port}</div>
      `;
      grid.appendChild(card);
    }
  });
}

function selectPeer(id, p) {
  selectedPeer = { id, ...p };
  document.getElementById('selectedPeerInfo').style.display = 'block';
  document.getElementById('selAvatar').textContent = p.name.charAt(0).toUpperCase();
  document.getElementById('selName').textContent = p.name;
  document.getElementById('selIP').textContent = p.ip + ':' + p.tcp_port;
  refreshPeers();
  showToast('已选择 ' + p.name);
}

function addManualPeer() {
  const ip = document.getElementById('manualIP').value.trim();
  const port = parseInt(document.getElementById('manualPort').value) || {{TCP_PORT}};
  if (!ip) { showToast('请输入IP地址'); return; }

  fetch('/api/add_peer', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ip: ip, port: port})
  }).then(r => r.json()).then(data => {
    if (data.success) {
      showToast('已添加 ' + ip);
      document.getElementById('manualIP').value = '';
      refreshPeers();
    } else {
      showToast(data.error || '添加失败');
    }
  });
}

function testDirectConnect() {
  const ip = document.getElementById('directIP').value.trim();
  const port = parseInt(document.getElementById('directPort').value) || {{TCP_PORT}};
  if (!ip) { showToast('请输入IP地址'); return; }

  const result = document.getElementById('connectivityResult');
  result.innerHTML = '<div class="connectivity-test" style="background:#fff3cd;color:#856404;">正在测试连通性...</div>';

  fetch('/api/test_connect?ip=' + encodeURIComponent(ip) + '&port=' + port)
    .then(r => r.json())
    .then(data => {
      if (data.reachable) {
        result.innerHTML = '<div class="connectivity-test connectivity-ok">可以连通！可以发送文件。</div>';
      } else {
        result.innerHTML = '<div class="connectivity-test connectivity-fail">无法连通。请检查：1)对方是否运行了程序 2)IP和端口是否正确 3)防火墙是否放行</div>';
      }
    });
}

// ========== 发送给本机（远程设备访问时使用）==========
const sendToHostZone = document.getElementById('sendToHostZone');
sendToHostZone.ondragover = (e) => { e.preventDefault(); sendToHostZone.classList.add('dragover'); };
sendToHostZone.ondragleave = () => sendToHostZone.classList.remove('dragover');
sendToHostZone.ondrop = (e) => { e.preventDefault(); sendToHostZone.classList.remove('dragover'); handleSendToHost(e.dataTransfer.files); };

const shareStatus = document.getElementById('shareStatus');
const publishPaste = document.getElementById('publishPaste');
const pullClip = document.getElementById('pullClip');

function clipboardBody(files, text) {
  const blobs = files.length ? files : [new Blob([text])];
  const meta = {
    kind: files.length ? 'files' : 'text',
    entries: blobs.map(b => ({name: b.name || 'clipboard', size: b.size}))
  };
  return new Blob([JSON.stringify(meta), String.fromCharCode(10), ...blobs]);
}

async function shareRequest(action, body) {
  const response = await fetch('/api/clipboard/' + action, {
    method: 'POST', body,
    headers: {'X-Clipboard-Password': encodeURIComponent(visitorPasswordValue())}
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

if (publishPaste) {
  const withdraw = document.getElementById('withdrawClip');
  async function manageShare(action, body) {
    publishPaste.disabled = withdraw.disabled = true;
    shareStatus.textContent = '处理中…';
    try {
      const result = await shareRequest(action, body);
      shareStatus.textContent = result.message;
    } catch (error) {
      shareStatus.textContent = error.message;
    } finally {
      publishPaste.disabled = withdraw.disabled = false;
    }
  }
  publishPaste.onpaste = event => {
    event.preventDefault();
    const files = Array.from(event.clipboardData.files);
    const text = event.clipboardData.getData('text/plain');
    if (!files.length && !text) {
      shareStatus.textContent = '未读取到文字或文件';
      return;
    }
    manageShare('publish', clipboardBody(files, text));
  };
  withdraw.onclick = () => manageShare('withdraw');
  manageShare('status');
}

if (pullClip) {
  const fallback = document.getElementById('copyFallback');
  pullClip.onclick = async () => {
    pullClip.disabled = true;
    fallback.hidden = true;
    fallback.value = '';
    shareStatus.textContent = '正在获取…';
    const deadline = Date.now() + 5000;
    const timer = setInterval(() => {
      const left = Math.ceil((deadline - Date.now()) / 1000);
      pullClip.textContent = '获取主机剪贴板' + (left > 0 ? ' (' + left + 's)' : '');
      if (left <= 0) clearInterval(timer);
    }, 200);
    try {
      const data = await shareRequest('pull');
      if (data.url) {
        const link = document.createElement('a');
        link.href = data.url;
        link.download = data.name;
        link.click();
        shareStatus.textContent = '已请求下载 ' + data.name + '，请查看 Chrome 下载列表';
        return;
      }
      try {
        await navigator.clipboard.writeText(data.text);
      } catch {
        fallback.value = data.text;
        fallback.hidden = false;
        fallback.focus();
        fallback.select();
        if (!document.execCommand('copy')) {
          shareStatus.textContent = '文字已选中，请按 Ctrl+C 复制';
          return;
        }
        fallback.hidden = true;
        fallback.value = '';
      }
      shareStatus.textContent = '文字已复制，按 Ctrl+V 粘贴';
    } catch (error) {
      shareStatus.textContent = error.message;
    } finally {
      setTimeout(() => { pullClip.disabled = false; }, Math.max(0, deadline - Date.now()));
    }
  };
}

const clipButton = document.getElementById('clipSync');
if (clipButton) {
  const status = document.getElementById('clipStatus');
  const paste = document.getElementById('clipPaste');
  const progress = document.getElementById('clipProgress');
  let busy = false;
  let deadline = 0;

  function updateButton() {
    const seconds = Math.ceil((deadline - Date.now()) / 1000);
    clipButton.disabled = busy || seconds > 0;
    clipButton.textContent = seconds > 0 ? '同步剪贴板 (' + seconds + 's)' : '同步剪贴板';
  }

  function send(files, text) {
    paste.hidden = true;
    busy = true;
    updateButton();
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/clipboard');
    xhr.setRequestHeader('X-Clipboard-Password', encodeURIComponent(visitorPasswordValue()));
    xhr.responseType = 'json';
    progress.hidden = false;
    progress.value = 0;
    status.textContent = '正在上传…';
    xhr.upload.onprogress = e => {
      if (e.lengthComputable) progress.value = 100 * e.loaded / e.total;
      if (progress.value === 100) status.textContent = '正在写入主机剪贴板…';
    };
    xhr.onloadend = () => {
      busy = false;
      updateButton();
      progress.hidden = true;
      const result = xhr.response;
      status.textContent = result?.success ? '同步成功，可在主机按 ⌘V 粘贴' :
        result?.error || '同步失败，请检查网络连接';
      showToast(status.textContent);
      refreshReceived();
    };
    xhr.send(clipboardBody(files, text));
  }

  paste.onpaste = event => {
    event.preventDefault();
    if (busy || paste.hidden) return;
    const files = Array.from(event.clipboardData.files);
    const text = event.clipboardData.getData('text/plain');
    if (files.length || text) send(files, text);
    else status.textContent = '未读取到文字或文件，请重新复制后粘贴';
  };

  clipButton.onclick = async () => {
    if (busy || Date.now() < deadline) return;
    deadline = Date.now() + 5000;
    busy = true;
    paste.hidden = true;
    updateButton();
    const timer = setInterval(() => {
      updateButton();
      if (Date.now() >= deadline) clearInterval(timer);
    }, 250);
    status.textContent = '正在读取剪贴板…';
    try {
      const items = await navigator.clipboard.read();
      const files = [];
      for (const item of items) {
        const type = item.types.find(t => t.startsWith('image/'));
        if (type) files.push(new File([await item.getType(type)], 'clipboard.' + type.split('/')[1]));
      }
      if (files.length) return send(files);
      const plain = items.find(item => item.types.includes('text/plain'));
      if (plain) {
        const text = await (await plain.getType('text/plain')).text();
        if (text) return send([], text);
      }
    } catch {
      // LAN HTTP and some clipboard formats require a user paste event.
    }
    busy = false;
    updateButton();
    status.textContent = '请在下方按 ⌘V 或 Ctrl+V，粘贴后立即发送';
    paste.hidden = false;
    paste.focus();
  };
}

// 本机上传与中转共用队列。
const uploads = [];
let activeUploads = 0;
function startNextUpload() {
  if (activeUploads >= 2 || !uploads.length) return;
  const {xhr, form} = uploads.shift();
  activeUploads++;
  xhr.addEventListener('loadend', () => {
    activeUploads--;
    startNextUpload();
  }, {once: true});
  xhr.send(form);
}

function handleSendToHost(files) {
  for (const file of files) {
    uploadFileToHost(file);
  }
}

function uploadFileToHost(file) {
  const id = 'host-up-' + Date.now() + Math.random();
  const container = document.getElementById('hostProgressContainer');
  const item = document.createElement('div');
  item.className = 'progress-item';
  item.id = id;
  item.innerHTML = `
    <div class="progress-name">${file.name}</div>
    <div class="progress-bar-bg"><div class="progress-bar-fill" style="width:0%"></div></div>
    <div class="progress-text">0%</div>
    <div class="progress-status status-pending">等待</div>
  `;
  container.appendChild(item);

  const form = new FormData();
  form.append('file', file);
  const password = visitorPasswordValue();
  form.append('password', password);

  const xhr = new XMLHttpRequest();
  xhr.upload.onprogress = (e) => {
    if (e.lengthComputable) {
      const pct = Math.round(e.loaded / e.total * 100);
      item.querySelector('.progress-bar-fill').style.width = pct + '%';
      item.querySelector('.progress-text').textContent = pct + '%';
      item.querySelector('.progress-status').textContent = '上传中';
      item.querySelector('.progress-status').className = 'progress-status status-sending';
    }
  };
  xhr.onload = () => {
    if (xhr.status === 200) {
      const res = JSON.parse(xhr.responseText);
      if (res.success) {
        item.querySelector('.progress-status').textContent = '完成';
        item.querySelector('.progress-status').className = 'progress-status status-done';
        showToast(file.name + ' 已保存到本机');
        refreshReceived();
      } else {
        item.querySelector('.progress-status').textContent = '失败';
        item.querySelector('.progress-status').className = 'progress-status status-error';
        showToast(res.error || '保存失败');
      }
    } else {
      item.querySelector('.progress-status').textContent = '失败';
      item.querySelector('.progress-status').className = 'progress-status status-error';
      showToast(xhr.status === 401 ? '传输密码错误或未填写' : xhr.status === 503 ? '上传繁忙，请稍后重试' : '服务器错误');
    }
  };
  xhr.onerror = () => {
    item.querySelector('.progress-status').textContent = '失败';
    item.querySelector('.progress-status').className = 'progress-status status-error';
    showToast('网络错误');
  };
  xhr.open('POST', '/api/upload_to_host');
  xhr.setRequestHeader('X-Upload-Password', encodeURIComponent(password));
  uploads.push({xhr, form});
  startNextUpload();
}

// ========== 发送给其他主机 ==========
const dropZone = document.getElementById('dropZone');
dropZone.ondragover = (e) => { e.preventDefault(); dropZone.classList.add('dragover'); };
dropZone.ondragleave = () => dropZone.classList.remove('dragover');
dropZone.ondrop = (e) => { e.preventDefault(); dropZone.classList.remove('dragover'); handleFiles(e.dataTransfer.files); };

function handleFiles(files) {
  if (!selectedPeer) { showToast('请先选择一个目标主机'); return; }
  const password = document.getElementById('peerPassword').value;
  for (const file of files) {
    uploadFile(file, selectedPeer.ip, selectedPeer.tcp_port, password);
  }
}

function handleDirectFiles(files) {
  const ip = document.getElementById('directIP').value.trim();
  const port = parseInt(document.getElementById('directPort').value) || {{TCP_PORT}};
  if (!ip) { showToast('请输入对方IP地址'); return; }
  const password = document.getElementById('directPassword').value;
  for (const file of files) {
    uploadFile(file, ip, port, password);
  }
}

function uploadFile(file, targetIP, targetPort, targetPassword) {
  const id = 'up-' + Date.now() + Math.random();
  const container = document.getElementById('progressContainer');
  const item = document.createElement('div');
  item.className = 'progress-item';
  item.id = id;
  item.innerHTML = `
    <div class="progress-name">${file.name}</div>
    <div class="progress-bar-bg"><div class="progress-bar-fill" style="width:0%"></div></div>
    <div class="progress-text">0%</div>
    <div class="progress-status status-pending">等待</div>
  `;
  container.appendChild(item);

  const form = new FormData();
  form.append('file', file);
  form.append('target_ip', targetIP);
  form.append('target_port', targetPort);
  form.append('password', targetPassword || '');

  const xhr = new XMLHttpRequest();
  xhr.upload.onprogress = (e) => {
    if (e.lengthComputable) {
      const pct = Math.round(e.loaded / e.total * 100);
      item.querySelector('.progress-bar-fill').style.width = pct + '%';
      item.querySelector('.progress-text').textContent = pct + '%';
      item.querySelector('.progress-status').textContent = '发送中';
      item.querySelector('.progress-status').className = 'progress-status status-sending';
    }
  };
  xhr.onload = () => {
    if (xhr.status === 200) {
      const res = JSON.parse(xhr.responseText);
      if (res.success) {
        item.querySelector('.progress-status').textContent = '完成';
        item.querySelector('.progress-status').className = 'progress-status status-done';
        showToast(file.name + ' 发送成功');
      } else {
        item.querySelector('.progress-status').textContent = '失败';
        item.querySelector('.progress-status').className = 'progress-status status-error';
        showToast(res.error || '发送失败');
      }
    } else {
      item.querySelector('.progress-status').textContent = '失败';
      item.querySelector('.progress-status').className = 'progress-status status-error';
      showToast(xhr.status === 401 ? '传输密码错误或未填写' : xhr.status === 503 ? '上传繁忙，请稍后重试' : '服务器错误');
    }
  };
  xhr.onerror = () => {
    item.querySelector('.progress-status').textContent = '失败';
    item.querySelector('.progress-status').className = 'progress-status status-error';
    showToast('网络错误，请检查IP和端口');
  };
  xhr.open('POST', '/api/send');
  uploads.push({xhr, form});
  startNextUpload();
}

function refreshReceived() {
  fetch('/api/received').then(r => r.json()).then(data => {
    const list = document.getElementById('receivedList');
    if (data.length === 0) {
      list.innerHTML = '<div class="empty-state">暂无接收记录</div>';
      return;
    }
    list.innerHTML = '';
    data.reverse().forEach(f => {
      const item = document.createElement('div');
      item.className = 'received-item';
      const size = f.size < 1024 ? f.size + ' B' : f.size < 1024*1024 ? (f.size/1024).toFixed(1) + ' KB' : (f.size/1024/1024).toFixed(1) + ' MB';
      item.innerHTML = `<div class="name">${escHtml(f.name)}</div><div class="size">${size}</div>`;
      list.appendChild(item);
    });
  });
}

// ========== 文件下载（共享目录浏览）==========
function formatSize(s) {
  if (s < 1024) return s + ' B';
  if (s < 1048576) return (s/1024).toFixed(1) + ' KB';
  if (s < 1073741824) return (s/1048576).toFixed(1) + ' MB';
  return (s/1073741824).toFixed(2) + ' GB';
}

function escHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;')
                  .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function loadFiles(path) {
  currentPath = path || '';
  fetch('/api/list_files?path=' + encodeURIComponent(currentPath) + visitorPasswordQuery())
    .then(r => r.ok ? r.json() : r.json().catch(() => ({})).then(d => { throw new Error((d && d.error) || ('HTTP ' + r.status)); }))
    .then(items => {
      // 面包屑
      const bc = document.getElementById('breadcrumb');
      const parts = currentPath.split('/').filter(Boolean);
      let html = `<a onclick="loadFiles('')">🏠 根目录</a>`;
      let acc = '';
      parts.forEach(p => {
        acc = acc ? acc + '/' + p : p;
        const enc = encodeURIComponent(acc).replace(/'/g, '%27');
        html += ` / <a onclick="loadFiles(decodeURIComponent('${enc}'))">${escHtml(p)}</a>`;
      });
      bc.innerHTML = html;

      const list = document.getElementById('fileList');
      if (!items || items.length === 0) {
        list.innerHTML = '<div class="empty-state">此目录为空<br><small>把文件放到共享目录后点击刷新</small></div>';
        return;
      }
      list.innerHTML = '';
      // 先渲染文件夹
      items.filter(i => i.is_dir).forEach(i => {
        const el = document.createElement('div');
        el.className = 'file-item';
        el.innerHTML =
          '<span class="icon">📁</span>' +
          '<span class="meta"><span class="name">' + escHtml(i.name) + '</span></span>';
        el.querySelector('.name').onclick = () => loadFiles(i.path);
        list.appendChild(el);
      });
      // 再渲染文件
      items.filter(i => !i.is_dir).forEach(i => {
        const el = document.createElement('div');
        el.className = 'file-item';
        const hrefDl   = '/api/download?file=' + encodeURIComponent(i.path) + visitorPasswordQuery();
        const hrefOpen = '/api/download?inline=1&file=' + encodeURIComponent(i.path) + visitorPasswordQuery();
        el.innerHTML =
          '<span class="icon">📄</span>' +
          '<span class="meta">' +
            '<span class="name">' + escHtml(i.name) + '</span>' +
            '<span class="hash' + (i.sha256 ? '' : ' pending') + '" title="点击可全选，方便复制">' +
              (i.sha256 ? '<span class="hash-label">SHA-256:</span> ' + escHtml(i.sha256)
                        : 'SHA-256 计算中…') +
            '</span>' +
          '</span>' +
          '<span class="size">' + formatSize(i.size) + '</span>' +
          '<span class="actions">' +
            '<a class="btn btn-secondary dl-btn" href="' + hrefOpen + '" target="_blank" rel="noopener">打开</a>' +
            '<a class="btn dl-btn" href="' + hrefDl + '" download>下载</a>' +
          '</span>';
        // 点击文件名也可直接打开
        el.querySelector('.name').onclick = () => window.open(hrefOpen, '_blank', 'noopener');
        // 服务端还没算过哈希时异步补上，不阻塞列表显示
        if (!i.sha256) fetchSha256(el.querySelector('.hash'), i.path);
        list.appendChild(el);
      });
    })
    .catch(err => {
      document.getElementById('fileList').innerHTML =
        '<div class="empty-state">加载失败: ' + escHtml(err.message || err) + '<br><small>如果此主机设置了传输密码，请先在页面上方填写密码后点击刷新</small></div>';
    });
}

// 获取并显示某个文件的 SHA-256（服务端会缓存结果）
function fetchSha256(el, path) {
  fetch('/api/sha256?file=' + encodeURIComponent(path) + visitorPasswordQuery())
    .then(r => r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status)))
    .then(d => {
      if (!d || !d.sha256) throw new Error((d && d.error) || '无结果');
      el.classList.remove('pending');
      el.innerHTML = '<span class="hash-label">SHA-256:</span> ' + escHtml(d.sha256);
    })
    .catch(() => {
      el.classList.remove('pending');
      el.textContent = 'SHA-256 获取失败';
    });
}

setInterval(refreshPeers, 2000);
setInterval(refreshReceived, 3000);
refreshPeers();
refreshReceived();
loadFiles('');
</script>
</body>
</html>"""

# Each request contains one JSON line followed by the raw blobs in order.
def receive_clipboard(stream, length, folder=None):
    header = stream.readline(min(length, 65537))
    if len(header) > 65536 or not header.endswith(b'\n'):
        raise ValueError
    meta = json.loads(header)
    if not isinstance(meta, dict) or meta.get('kind') not in ('text', 'files'):
        raise ValueError
    entries = meta.get('entries')
    if not isinstance(entries, list) or not entries:
        raise ValueError
    remaining = length - len(header)
    for entry in entries:
        if not isinstance(entry, dict) or type(entry.get('size')) is not int or entry['size'] < 0:
            raise ValueError
        remaining -= entry['size']
        name = entry.get('name')
        if not isinstance(name, str) or name in ('', '.', '..') or any(c in name for c in '/\\\0'):
            raise ValueError
    if remaining or (meta['kind'] == 'text' and len(entries) != 1):
        raise ValueError

    paths = []
    try:
        for entry in entries:
            name = time.strftime('%H%M%S.txt') if meta['kind'] == 'text' else entry['name']
            root, ext = os.path.splitext(name)
            index = 0
            while True:
                path = os.path.abspath(os.path.join(folder or RECV_DIR, name))
                try:
                    output = open(path, 'xb')
                    break
                except FileExistsError:
                    index += 1
                    name = f'{root}_{index}{ext}'
            paths.append(path)
            with output:
                left = entry['size']
                while left:
                    chunk = stream.read(min(left, CHUNK_SIZE))
                    if not chunk:
                        raise ValueError
                    output.write(chunk)
                    left -= len(chunk)
    except Exception:
        for path in paths:
            os.unlink(path)
        raise
    return meta['kind'], paths


PASTEBOARD_SCRIPT = """
ObjC.import('AppKit')
function run(args) {
    const board = $.NSPasteboard.generalPasteboard
    const objects = $.NSMutableArray.alloc.init
    if (args[0] === 'text') {
        const value = $.NSString.alloc.initWithContentsOfFileEncodingError(args[1], $.NSUTF8StringEncoding, null)
        if (!value) throw Error('Invalid UTF-8')
        objects.addObject(value)
    } else {
        for (let i = 1; i < args.length; i++) objects.addObject($.NSURL.fileURLWithPath(args[i]))
    }
    board.clearContents
    if (!board.writeObjects(objects)) throw Error('Pasteboard write failed')
}
"""
pasteboard_lock = threading.Lock()


def write_clipboard(kind, paths):
    with pasteboard_lock:
        subprocess.run(['/usr/bin/osascript', '-l', 'JavaScript', '-e', PASTEBOARD_SCRIPT,
                        kind, *paths], check=True, timeout=15)


# Keep only the snapshot explicitly pasted on the host. Never expose live clipboard reads.
share_lock = threading.Lock()
shared_clip = None


def make_snapshot(stream, length):
    with tempfile.TemporaryDirectory() as folder:
        kind, paths = receive_clipboard(stream, length, folder)
        if kind == 'text':
            with open(paths[0], encoding='utf-8', newline='') as source:
                return {'text': source.read(), 'message': '已共享文字'}
        if len(paths) == 1:
            name = os.path.basename(paths[0])
            source = open(paths[0], 'rb')
        else:
            name = 'clipboard.zip'
            source = tempfile.TemporaryFile()
            try:
                with zipfile.ZipFile(source, 'w') as bundle:
                    for path in paths:
                        bundle.write(path, os.path.basename(path))
                source.flush()
            except Exception:
                source.close()
                raise
        return {'file': source, 'name': name, 'message': f'已共享 {len(paths)} 个文件 · {name}',
                'url': '/api/clipboard/download/' + secrets.token_urlsafe(32)}


def replace_snapshot(snapshot):
    global shared_clip
    with share_lock:
        old, shared_clip = shared_clip, snapshot
        if old and 'file' in old:
            old['file'].close()


upload_slots = threading.BoundedSemaphore(4)


def stream_upload(stream, headers, output):
    """读取浏览器单文件表单，只缓存分块、跨块分隔符和有限的字段。"""
    content = Message()
    content['Content-Type'] = headers.get('Content-Type', '')
    boundary = content.get_boundary()
    if content.get_content_type() != 'multipart/form-data' or not boundary or len(boundary) > 70:
        raise ValueError
    marker = b'--' + boundary.encode('ascii')
    delimiter = re.compile(rb'\r\n' + re.escape(marker) + rb'(\r\n|--)')
    remaining = int(headers.get('Content-Length', 0))
    buffer = bytearray()

    def fill():
        nonlocal remaining
        if remaining <= 0:
            raise ValueError
        chunk = stream.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise ValueError
        remaining -= len(chunk)
        buffer.extend(chunk)

    while len(buffer) < len(marker) + 2:
        fill()
    if not buffer.startswith(marker + b'\r\n'):
        raise ValueError
    del buffer[:len(marker) + 2]
    fields = {}
    while True:
        while (end := buffer.find(b'\r\n\r\n')) < 0:
            if len(buffer) > 16384:
                raise ValueError
            fill()
        if end > 16384:
            raise ValueError
        part = BytesHeaderParser(policy=policy.default).parsebytes(bytes(buffer[:end]))
        del buffer[:end + 4]
        key = part.get_param('name', header='content-disposition')
        if key not in ('file', 'target_ip', 'target_port', 'password') or key in fields:
            raise ValueError
        if key == 'file':
            name = os.path.basename(part.get_filename() or 'unnamed')
            if name in ('', '.', '..') or '\0' in name:
                raise ValueError
            fields[key] = name
        while True:
            match = delimiter.search(buffer)
            if match:
                if key == 'file':
                    output.write(buffer[:match.start()])
                else:
                    if match.start() > 8192:
                        raise ValueError
                    fields[key] = buffer[:match.start()].decode('utf-8')
                final = match.group(1) == b'--'
                del buffer[:match.end()]
                break
            if key == 'file':
                # 保留可能横跨下一块的 CRLF、边界和结尾标记。
                count = len(buffer) - (len(marker) + 3)
                if count > 0:
                    output.write(buffer[:count])
                    del buffer[:count]
            elif len(buffer) > 8192 + len(marker) + 4:
                raise ValueError
            fill()
        if final:
            if remaining + len(buffer) > 2 or 'file' not in fields:
                raise ValueError
            while remaining:
                fill()
            if buffer not in (b'', b'\r\n'):
                raise ValueError
            return fields


def publish_upload(path, name):
    """同一文件系统内原子发布，不覆盖并发上传的同名文件。"""
    root, ext = os.path.splitext(name)
    index = 0
    while True:
        candidate = f'{root}_{index}{ext}' if index else name
        try:
            dest = os.path.join(RECV_DIR, candidate)
            try:
                os.link(path, dest)
            except OSError as exc:
                # FAT/exFAT 等文件系统不支持硬链接，仍须独占创建目标。
                if exc.errno not in (errno.ENOTSUP, errno.EPERM, errno.ENOSYS) and getattr(exc, 'winerror', None) != 1:
                    raise
                with open(path, 'rb') as source:
                    output = open(dest, 'xb')
                    try:
                        with output:
                            shutil.copyfileobj(source, output, CHUNK_SIZE)
                    except Exception:
                        os.unlink(dest)
                        raise
            return candidate
        except FileExistsError:
            index += 1


class ThreadedHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

class RequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def is_local_client(self):
        """请求是否来自本机（本机访问页面时无需密码）"""
        ip = self.client_address[0]
        if ip.startswith('::ffff:'):
            ip = ip[7:]
        if ip in ('127.0.0.1', '::1'):
            return True
        return ip == MY_IP or ip in ALL_IPS

    def password_ok(self, supplied):
        if not TRANSFER_PASSWORD:
            return True
        if self.is_local_client():
            return True
        return password_matches(supplied, TRANSFER_PASSWORD)

    def require_password(self, supplied):
        if self.password_ok(supplied):
            return True
        self.send_json({"success": False, "error": "传输密码错误或未填写",
                        "auth_required": True}, status=401)
        return False

    def do_GET(self):
        if self.path.startswith('/api/clipboard/download/'):
            return self.download_snapshot()
        if self.path == '/':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            all_ips_str = ', '.join(ALL_IPS) if ALL_IPS else MY_IP
            password_section = ''
            visitor_section = ''
            if self.is_local_client():
                password_section = (
                    '<div class="section">'
                    '<div class="section-title">🔒 本机传输密码</div>'
                    '<div class="hint">默认为空表示不需要密码。设置后，其他机器向本机发送文件、'
                    '或打开本页上传/下载共享文件时都需要填写此密码。</div>'
                    '<div class="password-row">'
                    '<input type="text" id="localPassword" value="'
                    + html.escape(TRANSFER_PASSWORD, quote=True) + '" placeholder="留空表示不需要密码">'
                    '<button class="btn btn-secondary" onclick="randomPassword()">随机生成</button>'
                    '<button class="btn" onclick="savePassword()">保存</button>'
                    '<button class="btn btn-secondary" onclick="clearPassword()">清空</button>'
                    '</div></div>'
                )
            else:
                visitor_section = (
                    '<div class="section">'
                    '<div class="section-title">🔑 传输密码</div>'
                    '<div class="hint">如果此主机设置了传输密码，向它上传文件或下载共享目录文件前'
                    '请先填写；未设置可留空。</div>'
                    '<div class="password-row">'
                    '<input type="text" id="visitorPassword" placeholder="请输入此主机的传输密码">'
                    '<button class="btn btn-secondary" onclick="saveVisitorPassword()">记住密码</button>'
                    '</div></div>'
                )
            page = (HTML_PAGE
                    .replace('{{SHARE_SECTION}}', HOST_SHARE if self.is_local_client() else VISITOR_SHARE)
                    .replace('{{CLIPBOARD_SECTION}}', '' if self.is_local_client() else CLIPBOARD_SECTION)
                    .replace('{{MY_NAME}}', HOSTNAME)
                    .replace('{{MY_NAME_CHAR}}', HOSTNAME[0].upper() if HOSTNAME else 'H')
                    .replace('{{MY_IP}}', MY_IP)
                    .replace('{{ALL_IPS}}', all_ips_str)
                    .replace('{{WEB_PORT}}', str(WEB_PORT))
                    .replace('{{TCP_PORT}}', str(TCP_PORT))
                    .replace('{{PASSWORD_SECTION}}', password_section)
                    .replace('{{VISITOR_SECTION}}', visitor_section))
            self.wfile.write(page.encode('utf-8'))
        elif self.path == '/api/password':
            if not self.is_local_client():
                self.send_json({"success": False, "error": "只允许在本机查看或修改传输密码"}, status=403)
                return
            self.send_json({"success": True, "password": TRANSFER_PASSWORD,
                            "enabled": bool(TRANSFER_PASSWORD)})
        elif self.path == '/api/peers':
            with peers_lock:
                data = {k: {"ip": v["ip"], "name": v["name"], "tcp_port": v["tcp_port"],
                            "web_port": v["web_port"], "manual": v.get("manual", False)}
                        for k, v in peers.items()}
            self.send_json(data)
        elif self.path == '/api/received':
            files = []
            if os.path.exists(RECV_DIR):
                for f in sorted(os.listdir(RECV_DIR)):
                    fp = os.path.join(RECV_DIR, f)
                    if os.path.isfile(fp) and not f.startswith('.'):
                        files.append({"name": f, "size": os.path.getsize(fp), "time": os.path.getmtime(fp)})
            self.send_json(files)

        # ---------- 【新增】列出共享目录文件 ----------
        elif self.path.startswith('/api/list_files'):
            import urllib.parse
            parsed = urllib.parse.urlparse(self.path)
            params = urllib.parse.parse_qs(parsed.query)
            rel_path = params.get('path', [''])[0]
            if not self.require_password(params.get('password', [''])[0]):
                return

            base = os.path.abspath(SHARE_DIR)
            target = os.path.abspath(os.path.join(base, rel_path))
            # 防路径穿越
            if not (target == base or target.startswith(base + os.sep)):
                self.send_error(403)
                return

            items = []
            if os.path.isdir(target):
                try:
                    for name in sorted(os.listdir(target)):
                        fp = os.path.join(target, name)
                        rel = os.path.relpath(fp, base).replace('\\', '/')
                        if os.path.isdir(fp):
                            items.append({"name": name, "is_dir": True, "path": rel})
                        elif os.path.isfile(fp):
                            items.append({"name": name, "is_dir": False,
                                          "size": os.path.getsize(fp), "path": rel,
                                          # 已算过的直接带上，未算的由前端调 /api/sha256 补齐
                                          "sha256": sha_cache_get(fp)})
                except OSError:
                    pass
            self.send_json(items)

        # ---------- 计算共享目录中文件的 SHA-256 ----------
        elif self.path.startswith('/api/sha256'):
            import urllib.parse
            parsed = urllib.parse.urlparse(self.path)
            params = urllib.parse.parse_qs(parsed.query)
            rel_path = params.get('file', [''])[0]
            if not self.require_password(params.get('password', [''])[0]):
                return

            base = os.path.abspath(SHARE_DIR)
            target = os.path.abspath(os.path.join(base, rel_path))
            # 防路径穿越
            if not (target == base or target.startswith(base + os.sep)):
                self.send_error(403)
                return
            if not os.path.isfile(target):
                self.send_error(404)
                return

            digest = sha256_of_file(target)
            if digest is None:
                self.send_json({"success": False, "error": "无法读取文件"})
            else:
                self.send_json({"success": True, "sha256": digest,
                                "size": os.path.getsize(target)})

        # ---------- 【新增】下载/打开共享目录中的文件 ----------
        elif self.path.startswith('/api/download'):
            import urllib.parse, mimetypes
            parsed = urllib.parse.urlparse(self.path)
            params = urllib.parse.parse_qs(parsed.query)
            rel_path = params.get('file', [''])[0]
            inline = params.get('inline', ['0'])[0].lower() in ('1', 'true', 'yes')
            if not self.require_password(params.get('password', [''])[0]):
                return

            base = os.path.abspath(SHARE_DIR)
            target = os.path.abspath(os.path.join(base, rel_path))
            # 防路径穿越
            if not (target == base or target.startswith(base + os.sep)):
                self.send_error(403)
                return
            if not os.path.isfile(target):
                self.send_error(404)
                return

            filename = os.path.basename(target)
            size = os.path.getsize(target)
            quoted = urllib.parse.quote(filename)

            # 推断 MIME 类型（浏览器据此决定「打开」还是「下载」）
            ctype, _ = mimetypes.guess_type(filename)
            if not ctype:
                ctype = 'application/octet-stream'
            if ctype.startswith('text/') and 'charset' not in ctype:
                ctype += '; charset=utf-8'

            # 可执行脚本的类型强制下载，避免在浏览器里执行（XSS 风险）
            unsafe = ('text/html', 'application/xhtml+xml', 'image/svg+xml',
                      'application/xml', 'text/xml',
                      'application/javascript', 'text/javascript')
            base_ctype = ctype.split(';')[0].strip()

            if inline and base_ctype not in unsafe:
                disposition = 'inline'
                resp_ctype = ctype
            else:
                disposition = 'attachment'
                resp_ctype = 'application/octet-stream'

            # inline 时支持 HTTP Range（视频/音频可拖动进度条）
            start, end, partial = 0, size - 1, False
            if disposition == 'inline':
                range_header = self.headers.get('Range', '')
                m = re.match(r'bytes=(\d*)-(\d*)', range_header)
                if m and (m.group(1) or m.group(2)):
                    if m.group(1):
                        start = int(m.group(1))
                        if m.group(2):
                            end = min(int(m.group(2)), size - 1)
                    else:
                        suffix = int(m.group(2))
                        start = max(size - suffix, 0)
                        end = size - 1

                    if start > end or start >= size:
                        self.send_response(416)
                        self.send_header('Content-Range', f'bytes */{size}')
                        self.end_headers()
                        return
                    partial = True

            length = end - start + 1

            try:
                if partial:
                    self.send_response(206)
                    self.send_header('Content-Range', f'bytes {start}-{end}/{size}')
                else:
                    self.send_response(200)

                self.send_header('Content-Type', resp_ctype)
                self.send_header('Content-Disposition',
                                 f"{disposition}; filename=\"{quoted}\"; filename*=UTF-8''{quoted}")
                self.send_header('Content-Length', str(length))
                self.send_header('Accept-Ranges', 'bytes')
                self.send_header('Access-Control-Allow-Origin', '*')
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.end_headers()

                with open(target, 'rb') as f:
                    f.seek(start)
                    remaining = length
                    while remaining > 0:
                        chunk = f.read(min(CHUNK_SIZE, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass

        elif self.path.startswith('/api/test_connect'):
            import urllib.parse
            parsed = urllib.parse.urlparse(self.path)
            params = urllib.parse.parse_qs(parsed.query)
            ip = params.get('ip', [''])[0]
            port = int(params.get('port', [TCP_PORT])[0])
            reachable = test_connectivity(ip, port) if ip else False
            self.send_json({"reachable": reachable, "ip": ip, "port": port})
        else:
            self.send_error(404)

    def handle_share(self, action):
        password = self.headers.get('X-Clipboard-Password')
        if password is None or (action != 'pull' and not self.is_local_client()):
            self.send_json({'error': '无权操作主机共享'}, 403)
            return
        if not self.require_password(unquote(password)):
            return
        if action == 'publish':
            try:
                length = int(self.headers.get('Content-Length', 0))
                if length <= 0:
                    raise ValueError
                snapshot = make_snapshot(self.rfile, length)
            except (ValueError, OSError, zipfile.LargeZipFile):
                self.send_json({'error': '发布失败，请检查文件和可用空间'}, 400)
                return
            replace_snapshot(snapshot)
        elif action == 'withdraw':
            replace_snapshot(None)
        elif action not in ('pull', 'status'):
            self.send_error(404)
            return
        with share_lock:
            snapshot = shared_clip
        if action != 'pull':
            self.send_json({'message': snapshot['message'] if snapshot else '当前未共享'})
        elif not snapshot:
            self.send_json({'error': '主机尚未共享，请先在主机页面粘贴内容'}, 404)
        elif 'text' in snapshot:
            self.send_json({'text': snapshot['text']})
        else:
            self.send_json({'name': snapshot['name'], 'url': snapshot['url']})

    def download_snapshot(self):
        # Duplicate the descriptor under lock so withdrawal can close the original.
        with share_lock:
            snapshot = shared_clip
            if not snapshot or snapshot.get('url') != self.path:
                self.send_error(404)
                return
            fd = os.dup(snapshot['file'].fileno())
        try:
            size = os.fstat(fd).st_size
            self.send_response(200)
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Disposition', "attachment; filename*=UTF-8''" + quote(snapshot['name']))
            self.send_header('Content-Length', str(size))
            self.end_headers()
            offset = 0
            while offset < size:
                data = os.pread(fd, CHUNK_SIZE, offset)
                if not data:
                    break
                self.wfile.write(data)
                offset += len(data)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            os.close(fd)

    def handle_upload(self):
        local = self.path == '/api/upload_to_host'
        password = self.headers.get('X-Upload-Password')
        if local and password is not None and not self.require_password(unquote(password)):
            return
        if not upload_slots.acquire(blocking=False):
            self.send_json({"success": False, "error": "上传繁忙，请稍后重试"}, status=503)
            return
        try:
            # HTTP/1.0 每次只处理一个请求，避免停滞的客户端长期占用上传名额。
            if getattr(self, 'connection', None) is not None:
                self.connection.settimeout(60)
            with tempfile.TemporaryDirectory(dir=RECV_DIR, prefix='.upload-') as folder:
                path = os.path.join(folder, 'data')
                with open(path, 'xb') as output:
                    fields = stream_upload(self.rfile, self.headers, output)
                    size = output.tell()
                name = fields['file']
                supplied = fields.get('password', '')
                if local:
                    # 兼容旧页面把密码放在文件之后的表单。
                    if not self.require_password(supplied if password is None else unquote(password)):
                        return
                    actual = publish_upload(path, name)
                    self.send_json({"success": True, "filename": actual, "size": size})
                else:
                    target = fields.get('target_ip')
                    port = int(fields.get('target_port', '0'))
                    if not target or not 0 < port <= 65535:
                        raise ValueError
                    success, error = send_file(path, target, port, filename=name, password=supplied)
                    self.send_json({"success": True, "filename": name} if success else
                                   {"success": False, "error": error or "发送失败"})
        except ValueError:
            self.send_json({"success": False, "error": "上传参数无效或数据不完整"}, status=400)
        except OSError:
            self.send_json({"success": False, "error": "无法保存或转发文件"}, status=500)
        finally:
            upload_slots.release()

    def do_POST(self):
        if self.path.startswith('/api/clipboard/'):
            return self.handle_share(self.path[len('/api/clipboard/'):])
        if self.path == '/api/clipboard':
            from urllib.parse import unquote
            password = self.headers.get('X-Clipboard-Password')
            if password is None:
                self.send_json({"success": False, "error": "缺少剪贴板请求头"}, status=400)
                return
            if not self.require_password(unquote(password)):
                return
            try:
                length = int(self.headers.get('Content-Length', 0))
                if length <= 0:
                    raise ValueError
                kind, paths = receive_clipboard(self.rfile, length)
            except ValueError:
                self.send_json({"success": False, "error": "剪贴板数据无效或不完整"}, status=400)
                return
            except OSError:
                self.send_json({"success": False, "error": "无法保存剪贴板文件"}, status=500)
                return
            try:
                write_clipboard(kind, paths)
            except (OSError, subprocess.SubprocessError):
                self.send_json({"success": False, "error": "已保存到 received，但无法写入主机剪贴板"}, status=500)
                return
            self.send_json({"success": True})
            return

        if self.path in ('/api/upload_to_host', '/api/send'):
            return self.handle_upload()

        elif self.path == '/api/password':
            if not self.is_local_client():
                self.send_json({"success": False, "error": "只允许在本机查看或修改传输密码"}, status=403)
                return
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length).decode('utf-8')
            try:
                data = json.loads(body) if body else {}
            except Exception:
                self.send_json({"success": False, "error": "请求格式错误"}, status=400)
                return
            global TRANSFER_PASSWORD
            if data.get('generate'):
                new_password = secrets.token_urlsafe(9)
            else:
                new_password = data.get('password', '')
                if not isinstance(new_password, str):
                    self.send_json({"success": False, "error": "密码格式错误"}, status=400)
                    return
                new_password = new_password.strip()
            if len(new_password) > 128:
                self.send_json({"success": False, "error": "密码最长 128 个字符"}, status=400)
                return
            try:
                save_transfer_password(new_password)
            except OSError as e:
                self.send_json({"success": False, "error": f"保存密码失败：{e}"}, status=500)
                return
            if TRANSFER_PASSWORD != new_password:
                replace_snapshot(None)
            TRANSFER_PASSWORD = new_password
            self.send_json({"success": True, "password": TRANSFER_PASSWORD,
                            "enabled": bool(TRANSFER_PASSWORD)})

        elif self.path == '/api/add_peer':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length).decode('utf-8')
            data = json.loads(body)
            ip = data.get('ip', '').strip()
            port = int(data.get('port', TCP_PORT))

            if not ip:
                self.send_json({"success": False, "error": "IP不能为空"})
                return

            if not test_connectivity(ip, port):
                self.send_json({"success": False, "error": f"无法连接到 {ip}:{port}，请确认对方已运行程序且防火墙已放行"})
                return

            peer_id = f"manual_{ip}_{port}"
            with peers_lock:
                peers[peer_id] = {
                    "ip": ip,
                    "name": f"主机({ip})",
                    "tcp_port": port,
                    "web_port": port - 1,
                    "last_seen": time.time(),
                    "manual": True,
                }
            self.send_json({"success": True})

        else:
            self.send_error(404)

    def send_json(self, data, status=200):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        if self.path.startswith('/api/clipboard/'):
            self.send_header('Cache-Control', 'no-store')
        else:
            self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(data).encode('utf-8'))

# ============ 启动 ============
if __name__ == '__main__':
    print("=" * 60)
    print("  局域网文件互传工具 (支持跨子网/WiFi-有线混合)")
    print("=" * 60)
    print(f"  设备名: {HOSTNAME}")
    print(f"  设备ID: {DEVICE_ID}")
    print(f"  本机IP: {MY_IP}")
    print(f"  所有IP: {', '.join(ALL_IPS) if ALL_IPS else MY_IP}")
    print(f"  Web端口: {WEB_PORT}")
    print(f"  TCP端口: {TCP_PORT}")
    print(f"  UDP端口: {UDP_PORT}")
    print(f"  接收目录: {os.path.abspath(RECV_DIR)}")
    print(f"  共享目录: {os.path.abspath(SHARE_DIR)}")
    print("=" * 60)
    print(f"\n  请打开浏览器访问: http://{MY_IP}:{WEB_PORT}")
    print("  在同一局域网的其他电脑上运行此脚本即可互相发现")
    print("  把要共享下载的文件放到 shared 目录即可被其他主机下载\n")

    threading.Thread(target=discovery_sender, daemon=True).start()
    threading.Thread(target=discovery_listener, daemon=True).start()
    threading.Thread(target=peer_cleanup, daemon=True).start()
    threading.Thread(target=tcp_receiver, daemon=True).start()

    server = ThreadedHTTPServer(('', WEB_PORT), RequestHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[退出] 服务已停止")
        server.shutdown()
