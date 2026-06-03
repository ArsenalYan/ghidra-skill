#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
PARENT_DIR="$(dirname "$PROJECT_DIR")"

echo "=== Ghidra MCP 技能初始化 ==="

# ── Ghidra ──────────────────────────────────────────────────────
GHIDRA_DST="$PROJECT_DIR/ghidra_11.4_PUBLIC"

if [ -d "$GHIDRA_DST" ]; then
    echo "Ghidra 已存在: $GHIDRA_DST"
else
    GHIDRA_SRC="${GHIDRA_INSTALL_DIR:-$PARENT_DIR/ghidra_11.4_PUBLIC}"
    if [ -d "$GHIDRA_SRC" ]; then
        echo "链接 Ghidra: $GHIDRA_SRC → $GHIDRA_DST"
        ln -s "$GHIDRA_SRC" "$GHIDRA_DST"
    else
        echo "警告: 未找到 Ghidra，请设置 GHIDRA_INSTALL_DIR 或将 ghidra_11.4_PUBLIC 复制到当前目录。"
    fi
fi

# ── JDK ─────────────────────────────────────────────────────────
JAVA_DST="$PROJECT_DIR/jdk-21.0.7"

if [ -d "$JAVA_DST" ]; then
    echo "JDK 已存在: $JAVA_DST"
else
    JAVA_SRC="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}"
    if [ -d "$JAVA_SRC" ]; then
        echo "链接 JDK: $JAVA_SRC → $JAVA_DST"
        ln -s "$JAVA_SRC" "$JAVA_DST"
    else
        echo "警告: 未找到 JDK，请设置 JAVA_HOME 或将 jdk-21.0.7 复制到当前目录。"
    fi
fi

# ── 修复原生二进制执行权限 ──────────────────────────────────────
if [ -d "$GHIDRA_DST" ]; then
    echo "修复 Ghidra 原生二进制执行权限..."
    find "$GHIDRA_DST" -type f \( -name "*.so" -o -name "decompile" -o -name "sleigh" -o -name "lzfse" -o -name "demangler*" \) -exec chmod +x {} \; 2>/dev/null || true
fi

# ── Python 依赖 ─────────────────────────────────────────────────
echo "安装 Python 依赖..."
pip install -r "$PROJECT_DIR/requirements.txt" 2>&1 | tail -3

echo ""
echo "=== 初始化完成 ==="
echo "启动 MCP 服务器: python $PROJECT_DIR/server.py"
echo "TCP 模式:          python $PROJECT_DIR/server.py --transport tcp --host 127.0.0.1 --port 9876"
echo "Claude Code 集成请参考 CLAUDE.md 或 README.md"

