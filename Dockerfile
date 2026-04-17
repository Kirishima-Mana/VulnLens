# ============================================================
# VulnLens Dockerfile — 多阶段构建
# 基于 LLM 的自动化源代码安全审计与漏洞扫描工具
# ============================================================

# ---------- 阶段1：构建依赖 ----------
FROM python:3.12-slim AS builder

WORKDIR /build

# 安装构建依赖
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ---------- 阶段2：运行时镜像 ----------
FROM python:3.12-slim AS runtime

LABEL maintainer="VulnLens Contributors"
LABEL description="VulnLens - 基于LLM的自动化源代码安全审计工具"
LABEL version="0.1.0"

# 安装运行时系统依赖
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        git \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# 从构建阶段复制 Python 依赖
COPY --from=builder /install /usr/local

# 设置工作目录
WORKDIR /app

# 复制项目文件
COPY . .

# 安装 VulnLens 包
RUN pip install --no-cache-dir -e .

# 创建非 root 用户运行
RUN groupadd -r vulnlens && \
    useradd -r -g vulnlens -m vulnlens && \
    mkdir -p /target && \
    chown -R vulnlens:vulnlens /app /target

USER vulnlens

# 扫描目标挂载点
VOLUME ["/target"]

# 默认环境变量
ENV VULNLENS_LLM_BASE_URL="http://host.docker.internal:11434"
ENV VULNLENS_LLM_MODEL="qwen2.5-coder:7b"
ENV PYTHONUNBUFFERED=1

# 健康检查
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "from vulnlens.scanner.engine import ScanEngine; print('OK')" || exit 1

# 默认入口：显示帮助
ENTRYPOINT ["python", "-m", "vulnlens"]
CMD ["--help"]
