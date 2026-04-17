# 🔍 VulnLens — 漏洞透镜

> 基于 LLM 的自动化源代码安全审计与漏洞扫描工具

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://python.org)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg)](https://docker.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## 📖 项目简介

VulnLens 是一款面向信息安全从业者的智能代码安全审计工具，结合了**静态分析规则引擎**与**本地轻量级大语言模型 (LLM)** 的双重检测能力，能够自动扫描源代码中的安全漏洞、敏感信息泄露和不安全编码模式。

与传统的 SAST 工具（如 Semgrep、Bandit）不同，VulnLens 利用 LLM 的语义理解能力，能够：
- 🧠 **理解代码上下文**：不仅匹配模式，还能理解代码意图和数据流
- 🔗 **追踪跨函数漏洞链**：识别跨多个函数/文件的安全问题
- 📝 **生成修复建议**：为每个发现的漏洞提供自然语言解释和修复代码
- 🛡️ **零数据泄露**：完全本地运行，代码不会发送到外部 API

## 🌟 背景意义

随着软件供应链攻击频发（SolarWinds、Log4Shell 等），源代码安全审计的重要性日益凸显。传统静态分析工具基于规则匹配，误报率高且无法理解语义上下文。而基于云端的 AI 审计服务（如 GitHub Copilot Security）需要将代码上传至第三方，存在数据泄露风险。

VulnLens 的核心价值在于：
1. **本地化部署**：代码不出本机，满足企业安全合规要求
2. **LLM 语义增强**：结合轻量级 LLM（如 Ollama + CodeLlama/Qwen2.5-Coder）进行深度语义分析
3. **规则 + AI 双引擎**：快速规则扫描 + 深度 LLM 分析，兼顾速度与精度
4. **开箱即用**：Docker 一键部署，5 分钟即可开始扫描

## 🏗️ 系统架构

```mermaid
graph TB
    subgraph CLI["🖥️ CLI 入口"]
        A[vulnlens scan]
    end

    subgraph Scanner["🔍 规则引擎"]
        B[静态规则匹配器]
        C[AST 语法分析器]
        D[模式匹配引擎]
    end

    subgraph LLM["🧠 LLM 审计引擎"]
        E[Prompt 构造器]
        F[Ollama 本地推理]
        G[结果解析器]
    end

    subgraph Core["⚡ 核心调度"]
        H[任务调度器]
        I[结果聚合器]
    end

    subgraph Output["📊 输出层"]
        J[终端报告]
        K[JSON/SARIF]
        L[HTML 报告]
    end

    A --> H
    H --> B
    H --> C
    H --> D
    H --> E
    B --> I
    C --> I
    D --> I
    E --> F --> G --> I
    I --> J
    I --> K
    I --> L

    style Scanner fill:#e1f5fe
    style LLM fill:#fff3e0
    style Core fill:#e8f5e9
    style Output fill:#fce4ec
```

## 📁 项目结构

```
VulnLens/
├── vulnlens/                 # 核心包
│   ├── cli.py               # 命令行入口
│   ├── scanner/             # 规则扫描引擎
│   │   ├── engine.py        # 扫描调度核心
│   │   └── rules.py         # 内置安全规则
│   ├── llm/                 # LLM 审计模块
│   │   ├── auditor.py       # LLM 审计逻辑
│   │   └── prompts.py       # Prompt 模板
│   ├── parsers/             # 代码解析器
│   │   ├── python_parser.py # Python AST 解析
│   │   ├── js_parser.py     # JavaScript 解析
│   │   └── generic_parser.py# 通用文本解析
│   ├── models/              # 数据模型
│   │   └── vulnerability.py # 漏洞数据结构
│   └── utils/               # 工具函数
│       └── helpers.py       # 辅助函数
├── tests/                   # 测试套件
├── examples/                # 示例代码
├── Dockerfile               # 容器化部署
├── docker-compose.yml       # 编排配置
└── requirements.txt         # Python 依赖
```

## 🚀 快速开始

### 方式一：Docker 部署（推荐）

```bash
# 构建镜像
docker compose build

# 扫描本地代码目录
docker compose run vulnlens scan /target/code

# 仅使用规则引擎（无需 LLM）
docker compose run vulnlens scan /target/code --no-llm

# 完整审计（规则 + LLM）
docker compose run vulnlens scan /target/code --with-llm
```

### 方式二：本地安装

```bash
# 克隆仓库
git clone https://github.com/YOUR_USERNAME/VulnLens.git
cd VulnLens

# 安装依赖
pip install -r requirements.txt

# 扫描代码
python -m vulnlens scan ./examples/vulnerable_code

# 启用 LLM 审计（需先安装 Ollama）
python -m vulnlens scan ./examples/vulnerable_code --with-llm
```

### LLM 配置

VulnLens 默认使用本地 [Ollama](https://ollama.ai) 作为 LLM 推理后端：

```bash
# 安装 Ollama
curl -fsSL https://ollama.ai/install.sh | sh

# 拉取推荐模型
ollama pull qwen2.5-coder:7b
```

也可通过环境变量配置：
```bash
export VULNLENS_LLM_BASE_URL="http://localhost:11434"
export VULNLENS_LLM_MODEL="qwen2.5-coder:7b"
```

## 🔧 技术栈

| 组件 | 技术选型 | 说明 |
|------|---------|------|
| 语言 | Python 3.10+ | 核心开发语言 |
| AST 解析 | `ast` / `tree-sitter` | 多语言语法树分析 |
| LLM 推理 | Ollama API | 本地模型推理服务 |
| 规则引擎 | 自研模式匹配 | 正则 + AST 语义规则 |
| CLI 框架 | Click | 命令行界面 |
| 输出格式 | JSON / SARIF / HTML | 多格式报告 |
| 容器化 | Docker + docker-compose | 一键部署 |
| 测试 | pytest | 单元测试 + 集成测试 |

## 📋 内置检测规则

| 规则 ID | 类别 | 描述 |
|---------|------|------|
| VL-P001 | 注入 | SQL 注入风险 |
| VL-P002 | 注入 | 命令注入风险 |
| VL-P003 | 注入 | 路径遍历风险 |
| VL-P004 | 密码学 | 弱哈希算法使用 |
| VL-P005 | 密码学 | 硬编码密钥/密码 |
| VL-P006 | 认证 | 不安全的会话管理 |
| VL-P007 | 输入验证 | 未验证的用户输入 |
| VL-P008 | 配置 | 调试模式开启 |
| VL-J001 | 注入 | JavaScript XSS 风险 |
| VL-J002 | 注入 | eval() 不安全使用 |
| VL-J003 | 配置 | 不安全的 CORS 配置 |

## 📄 许可证

[MIT License](LICENSE)

## 🤝 贡献

欢迎提交 Issue 和 Pull Request！

---

> **VulnLens** — 让每一行代码都经得起安全审视 🔍
