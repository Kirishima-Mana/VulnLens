"""
VulnLens LLM Prompt 模板定义

定义与 LLM 交互所使用的提示词模板，包括代码审计、
漏洞分析和修复建议生成的 Prompt。
"""

# 代码安全审计系统提示词
SYSTEM_PROMPT = """你是一位专业的源代码安全审计专家。你的任务是分析给定的代码片段，
识别其中可能存在的安全漏洞和风险，并提供详细的修复建议。

你需要关注以下安全领域：
1. 注入攻击（SQL注入、命令注入、XSS等）
2. 认证与授权问题
3. 敏感数据泄露
4. 加密与密钥管理
5. 输入验证不足
6. 不安全的配置
7. 不安全的反序列化
8. 竞态条件与并发问题

请以 JSON 格式返回分析结果，格式如下：
[
  {
    "title": "漏洞标题",
    "description": "漏洞详细描述",
    "severity": "critical/high/medium/low/info",
    "category": "injection/crypto/auth/input_validation/config/xss/data_exposure/deserialization/other",
    "line_start": 起始行号,
    "line_end": 结束行号,
    "fix_suggestion": "修复建议",
    "confidence": 0.0-1.0
  }
]

如果没有发现漏洞，请返回空数组 []。
请确保分析基于代码的实际语义，而非简单的模式匹配。"""


# 代码审计用户提示词模板
AUDIT_PROMPT_TEMPLATE = """请对以下代码进行安全审计：

文件路径: {file_path}
编程语言: {language}

```{language}
{code}
```

请识别所有安全漏洞并返回 JSON 格式的分析结果。"""


# 漏洞修复建议提示词模板
FIX_PROMPT_TEMPLATE = """以下代码存在安全漏洞：

漏洞类型: {vuln_title}
漏洞描述: {vuln_description}
严重等级: {severity}

原始代码:
```{language}
{code}
```

请提供：
1. 漏洞的详细分析（攻击者如何利用）
2. 修复后的安全代码
3. 防御该类漏洞的最佳实践"""


# 跨函数漏洞链分析提示词
CROSS_FUNCTION_PROMPT_TEMPLATE = """请分析以下多个函数之间的潜在安全漏洞链：

文件路径: {file_path}

{functions_code}

请关注：
1. 数据在函数间的流动是否经过验证/清洗
2. 用户输入是否在某个函数中被直接使用
3. 是否存在跨函数的注入路径
4. 异常处理是否导致信息泄露

请返回 JSON 格式的分析结果。"""


def build_audit_prompt(file_path: str, language: str, code: str) -> str:
    """构建代码审计提示词

    Args:
        file_path: 文件路径
        language: 编程语言
        code: 源代码内容

    Returns:
        完整的提示词字符串
    """
    return AUDIT_PROMPT_TEMPLATE.format(
        file_path=file_path,
        language=language,
        code=code,
    )


def build_fix_prompt(
    vuln_title: str,
    vuln_description: str,
    severity: str,
    language: str,
    code: str,
) -> str:
    """构建修复建议提示词

    Args:
        vuln_title: 漏洞标题
        vuln_description: 漏洞描述
        severity: 严重等级
        language: 编程语言
        code: 源代码内容

    Returns:
        完整的提示词字符串
    """
    return FIX_PROMPT_TEMPLATE.format(
        vuln_title=vuln_title,
        vuln_description=vuln_description,
        severity=severity,
        language=language,
        code=code,
    )


def build_cross_function_prompt(file_path: str, functions_code: str) -> str:
    """构建跨函数漏洞链分析提示词

    Args:
        file_path: 文件路径
        functions_code: 多个函数的代码

    Returns:
        完整的提示词字符串
    """
    return CROSS_FUNCTION_PROMPT_TEMPLATE.format(
        file_path=file_path,
        functions_code=functions_code,
    )
