#!/bin/bash
# ============================================================
# localsend 服务关闭脚本
#
# 无论服务是用什么方式启动的（终端里直接跑、nohup、DSH 后台任务、
# setsid 等），只要它还在运行，本脚本都能把它关掉。
#
# 原理：
#   1. 优先读 /tmp/localsend.pid；
#   2. 再用 pgrep 找出命令行里带 “python + main.py” 的进程，
#      并用 lsof 核对它的工作目录是否就是这个项目目录；
#   3. 两个条件都满足才动手，避免误杀其他项目的 main.py。
#
# 用法：
#   ./stop.sh              正常关闭（先 SIGTERM，等 5 秒不退再 SIGKILL）
#   ./stop.sh -n           只列出会被关闭的进程，不真的关（dry-run）
#   ./stop.sh -f           直接 SIGKILL，立即关闭
#   ./stop.sh -p 8088      关闭监听指定 Web 端口的进程（找不到进程时兜底）
#   ./stop.sh -h           查看帮助
# ============================================================
set -u

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="/tmp/localsend.pid"
SELF=$$
GRACE=5
FORCE=0
DRYRUN=0
PORT=""
PIDS=""

usage() {
  sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    -n|--dry-run) DRYRUN=1 ;;
    -f|--force)   FORCE=1 ;;
    -p|--port)
      if [ $# -lt 2 ]; then
        echo "错误：-p 后面要跟端口号" >&2
        exit 2
      fi
      PORT="$2"
      shift
      ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "未知参数：$1（用 -h 查看用法）" >&2
      exit 2
      ;;
  esac
  shift
done

if [ -n "$PORT" ]; then
  case "$PORT" in
    ''|*[!0-9]*)
      echo "错误：端口必须是数字：$PORT" >&2
      exit 2
      ;;
  esac
fi

# 读取进程命令行（沙箱里 ps 不可用时退回 pgrep）
cmdline_of() {
  if ps -ww -o command= -p "$1" >/dev/null 2>&1; then
    ps -ww -o command= -p "$1" 2>/dev/null
  else
    pgrep -fl '.' 2>/dev/null | awk -v p="$1" '$1 == p { $1 = ""; sub(/^ /, ""); print; exit }'
  fi
}

# 读取进程工作目录（macOS/Linux 都需要 lsof）
cwd_of() {
  lsof -a -p "$1" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' | head -1
}

port_pid() {
  lsof -nP -iTCP:"$1" -sTCP:LISTEN -t 2>/dev/null | head -1
}

add_pid() {
  case " $PIDS " in
    *" $1 "*) ;;
    *) PIDS="$PIDS $1" ;;
  esac
}

# 判断某个 PID 是否属于本项目
is_ours() {
  _pid="$1"

  [ "$_pid" = "$SELF" ] && return 1
  kill -0 "$_pid" 2>/dev/null || return 1

  _cmd=$(cmdline_of "$_pid")

  # 必须是 python 解释器直接运行 main.py：
  # 排除 vim main.py、less main.py，以及 “bash -c '...python main.py...'” 这类外层包装 shell
  case "$_cmd" in
    *main.py*) ;;
    *) return 1 ;;
  esac
  _first=${_cmd%% *}
  _base=${_first##*/}
  # macOS 框架版 Python 的可执行文件名是大写开头的 Python，转小写再判断
  _base=$(printf '%s' "$_base" | tr 'A-Z' 'a-z')
  case "$_base" in
    python|python[0-9]*|pythonw*) ;;
    *) return 1 ;;
  esac

  _cwd=$(cwd_of "$_pid")
  if [ -n "$_cwd" ] && [ "$_cwd" = "$DIR" ]; then
    return 0
  fi

  # 工作目录读不到时，退而检查命令行里是否带本目录的绝对路径
  case "$_cmd" in
    *"$DIR"*) return 0 ;;
  esac

  return 1
}

# ---------- 1. 收集要关闭的进程 ----------
if [ -n "$PORT" ]; then
  _p=$(port_pid "$PORT")
  if [ -n "$_p" ]; then
    add_pid "$_p"
  fi
else
  # 1.1 pid 文件
  if [ -f "$PID_FILE" ]; then
    _p=$(tr -cd '0-9' < "$PID_FILE")
    if [ -n "$_p" ] && is_ours "$_p"; then
      add_pid "$_p"
    fi
  fi

  # 1.2 按命令行扫描（这样即使没有 pid 文件、由 DSH 后台启动也能找到）
  for _p in $(pgrep -f 'main\.py' 2>/dev/null); do
    if is_ours "$_p"; then
      add_pid "$_p"
    fi
  done
fi

# ---------- 2. 没有在跑就直接结束 ----------
if [ -z "$PIDS" ]; then
  echo "没有发现运行中的 localsend 实例。"
  if [ -f "$PID_FILE" ]; then
    rm -f "$PID_FILE"
    echo "已清理过期的 pid 文件：$PID_FILE"
  fi
  exit 0
fi

# ---------- 3. 展示目标进程 ----------
echo "发现以下 localsend 进程（目录：${DIR}）："
for _p in $PIDS; do
  _cmd=$(cmdline_of "$_p")
  _cwd=$(cwd_of "$_p")
  printf '  PID %-7s %s' "$_p" "${_cmd:-<未知命令>}"
  [ -n "$_cwd" ] && printf '  [cwd: %s]' "$_cwd"
  printf '\n'
done

if [ "$DRYRUN" = "1" ]; then
  echo "（-n 仅预览，未执行任何操作）"
  exit 0
fi

# ---------- 4. 先礼后兵 ----------
if [ "$FORCE" = "1" ]; then
  echo "强制结束（SIGKILL）..."
  for _p in $PIDS; do
    kill -KILL "$_p" 2>/dev/null
  done
  ALIVE=""
else
  echo "发送 SIGTERM，最多等待 ${GRACE} 秒..."
  for _p in $PIDS; do
    kill -TERM "$_p" 2>/dev/null
  done

  _waited=0
  while [ "$_waited" -lt "$GRACE" ]; do
    ALIVE=""
    for _p in $PIDS; do
      kill -0 "$_p" 2>/dev/null && ALIVE="$ALIVE $_p"
    done
    [ -z "$ALIVE" ] && break
    sleep 1
    _waited=$((_waited + 1))
  done

  if [ -n "$ALIVE" ]; then
    echo "仍未退出，改用 SIGKILL：$ALIVE"
    for _p in $ALIVE; do
      kill -KILL "$_p" 2>/dev/null
    done
    sleep 1
  fi
fi

# ---------- 5. 结果与收尾 ----------
ALIVE=""
for _p in $PIDS; do
  kill -0 "$_p" 2>/dev/null && ALIVE="$ALIVE $_p"
done

if [ -n "$ALIVE" ]; then
  echo "关闭失败，仍在运行：${ALIVE}（可尝试 sudo 或手动 kill -9）"
  exit 1
fi

echo "已关闭：$PIDS"

if [ -f "$PID_FILE" ]; then
  _pidfile_pid=$(tr -cd '0-9' < "$PID_FILE" 2>/dev/null)
  if [ -z "$_pidfile_pid" ] || ! kill -0 "$_pidfile_pid" 2>/dev/null; then
    rm -f "$PID_FILE"
    echo "已清理 pid 文件：$PID_FILE"
  fi
fi

exit 0
