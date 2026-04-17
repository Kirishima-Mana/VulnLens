#!/bin/bash
# VulnLens 扫描演示脚本

set -e

echo "🔍 VulnLens 扫描演示"
echo "====================="
echo ""

# 获取脚本所在目录
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VULN_DIR="$SCRIPT_DIR/vulnerable_code"

echo "📂 扫描目录: $VULN_DIR"
echo ""

# 方式1：仅规则引擎扫描
echo "━━━ 阶段1：规则引擎扫描 ━━━"
python -m vulnlens scan "$VULN_DIR" --severity low
echo ""

# 方式2：启用 LLM 审计（需要 Ollama 运行）
echo "━━━ 阶段2：LLM 深度审计 ━━━"
echo "（如需启用 LLM 审计，请先安装并运行 Ollama）"
echo "运行命令: python -m vulnlens scan $VULN_DIR --with-llm"
echo ""

# 查看内置规则
echo "━━━ 内置安全规则 ━━━"
python -m vulnlens rules
