"""
VulnLens LLM 审计器单元测试

测试 LLM 审计器的初始化、Prompt 构建和
漏洞解析逻辑（不依赖实际 Ollama 服务）。
"""

import json

import pytest

from vulnlens.llm.auditor import LLMAuditor, DEFAULT_BASE_URL, DEFAULT_MODEL
from vulnlens.llm.prompts import (
    build_audit_prompt,
    build_fix_prompt,
    build_cross_function_prompt,
)
from vulnlens.models.vulnerability import Severity, VulnerabilityCategory


class TestLLMAuditor:
    """LLM 审计器测试类"""

    def test_default_configuration(self):
        """测试默认配置"""
        auditor = LLMAuditor()
        assert auditor.base_url == DEFAULT_BASE_URL
        assert auditor.model == DEFAULT_MODEL
        assert auditor.timeout == 120

    def test_custom_configuration(self):
        """测试自定义配置"""
        auditor = LLMAuditor(
            base_url="http://custom:11434",
            model="custom-model",
            timeout=60,
        )
        assert auditor.base_url == "http://custom:11434"
        assert auditor.model == "custom-model"
        assert auditor.timeout == 60

    def test_environment_variable_configuration(self):
        """测试环境变量配置"""
        import os

        os.environ["VULNLENS_LLM_BASE_URL"] = "http://env-test:11434"
        os.environ["VULNLENS_LLM_MODEL"] = "env-model"

        try:
            auditor = LLMAuditor()
            assert auditor.base_url == "http://env-test:11434"
            assert auditor.model == "env-model"
        finally:
            del os.environ["VULNLENS_LLM_BASE_URL"]
            del os.environ["VULNLENS_LLM_MODEL"]

    def test_parse_vulnerabilities_valid_json(self):
        """测试解析有效的 LLM JSON 响应"""
        auditor = LLMAuditor()

        response = json.dumps([
            {
                "title": "SQL 注入漏洞",
                "description": "检测到字符串拼接构建 SQL 查询",
                "severity": "critical",
                "category": "injection",
                "line_start": 5,
                "line_end": 5,
                "fix_suggestion": "使用参数化查询",
                "confidence": 0.9,
            }
        ])

        lines = [
            "import sqlite3",
            "",
            "def get_user(user_id):",
            "    conn = sqlite3.connect('app.db')",
            '    query = f"SELECT * FROM users WHERE id = {user_id}"',
            "    cursor.execute(query)",
        ]

        vulns = auditor._parse_vulnerabilities(response, "test.py", lines)
        assert len(vulns) == 1
        assert vulns[0].title == "SQL 注入漏洞"
        assert vulns[0].severity == Severity.CRITICAL
        assert vulns[0].category == VulnerabilityCategory.INJECTION
        assert vulns[0].source == "llm"
        assert vulns[0].confidence == 0.9

    def test_parse_vulnerabilities_markdown_wrapped(self):
        """测试解析 Markdown 包裹的 JSON 响应"""
        auditor = LLMAuditor()

        response = '''```json
[
    {
        "title": "硬编码密码",
        "description": "检测到硬编码的密码",
        "severity": "high",
        "category": "cryptography",
        "line_start": 1,
        "line_end": 1,
        "fix_suggestion": "使用环境变量",
        "confidence": 0.85
    }
]
```'''
        lines = ['password = "secret123"']

        vulns = auditor._parse_vulnerabilities(response, "test.py", lines)
        assert len(vulns) == 1
        assert vulns[0].severity == Severity.HIGH

    def test_parse_vulnerabilities_empty_response(self):
        """测试解析空响应"""
        auditor = LLMAuditor()

        vulns = auditor._parse_vulnerabilities("", "test.py", [])
        assert len(vulns) == 0

        vulns = auditor._parse_vulnerabilities("[]", "test.py", [])
        assert len(vulns) == 0

    def test_parse_vulnerabilities_invalid_json(self):
        """测试解析无效 JSON 响应"""
        auditor = LLMAuditor()

        vulns = auditor._parse_vulnerabilities(
            "这不是 JSON 格式", "test.py", []
        )
        assert len(vulns) == 0

    def test_parse_vulnerabilities_partial_invalid(self):
        """测试部分无效的 JSON 响应（部分条目应被跳过）"""
        auditor = LLMAuditor()

        response = json.dumps([
            {
                "title": "有效漏洞",
                "description": "描述",
                "severity": "high",
                "category": "injection",
                "line_start": 1,
                "line_end": 1,
            },
            "这是无效条目",
            {
                "title": "另一个有效漏洞",
                "description": "描述",
                "severity": "medium",
                "category": "configuration",
                "line_start": 10,
                "line_end": 10,
            },
        ])

        lines = ["line"] * 20
        vulns = auditor._parse_vulnerabilities(response, "test.py", lines)
        assert len(vulns) == 2

    def test_parse_vulnerabilities_unknown_severity(self):
        """测试未知严重等级默认为 MEDIUM"""
        auditor = LLMAuditor()

        response = json.dumps([
            {
                "title": "测试",
                "description": "描述",
                "severity": "unknown_level",
                "category": "other",
                "line_start": 1,
                "line_end": 1,
            }
        ])

        vulns = auditor._parse_vulnerabilities(response, "test.py", ["line"])
        assert len(vulns) == 1
        assert vulns[0].severity == Severity.MEDIUM

    def test_is_available_when_service_down(self):
        """测试服务不可用时 is_available 返回 False"""
        auditor = LLMAuditor(base_url="http://nonexistent:99999")
        assert auditor.is_available() is False


class TestPromptBuilding:
    """Prompt 构建测试"""

    def test_build_audit_prompt(self):
        """测试构建审计 Prompt"""
        prompt = build_audit_prompt(
            file_path="app.py",
            language="python",
            code='password = "secret"',
        )
        assert "app.py" in prompt
        assert "python" in prompt
        assert 'password = "secret"' in prompt

    def test_build_fix_prompt(self):
        """测试构建修复建议 Prompt"""
        prompt = build_fix_prompt(
            vuln_title="SQL 注入",
            vuln_description="使用字符串拼接",
            severity="critical",
            language="python",
            code='query = f"SELECT * FROM {table}"',
        )
        assert "SQL 注入" in prompt
        assert "critical" in prompt

    def test_build_cross_function_prompt(self):
        """测试构建跨函数分析 Prompt"""
        prompt = build_cross_function_prompt(
            file_path="app.py",
            functions_code="def func1(): ...\ndef func2(): ...",
        )
        assert "app.py" in prompt
        assert "func1" in prompt
