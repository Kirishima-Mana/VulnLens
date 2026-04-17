"""
VulnLens LLM 审计模块

通过本地 LLM（Ollama）进行深度代码安全审计。
支持单文件审计和跨函数漏洞链分析。
"""

import json
import os
import time
from pathlib import Path
from typing import Optional

import requests

from vulnlens.models.vulnerability import (
    Severity,
    VulnerabilityCategory,
    SourceLocation,
    Vulnerability,
    ScanResult,
)
from vulnlens.llm.prompts import (
    SYSTEM_PROMPT,
    build_audit_prompt,
    build_cross_function_prompt,
)


# 默认 LLM 配置
DEFAULT_BASE_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5-coder:7b"
DEFAULT_TIMEOUT = 120  # 秒
DEFAULT_MAX_FILE_LINES = 500  # 单文件最大行数（超过则分段审计）


class LLMAuditor:
    """LLM 审计器

    使用本地 Ollama 服务进行代码安全审计，
    识别规则引擎难以检测的语义级漏洞。
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout: int = DEFAULT_TIMEOUT,
        max_file_lines: int = DEFAULT_MAX_FILE_LINES,
    ) -> None:
        """初始化 LLM 审计器

        Args:
            base_url: Ollama API 地址，默认从环境变量 VULNLENS_LLM_BASE_URL 读取
            model: 使用的模型名称，默认从环境变量 VULNLENS_LLM_MODEL 读取
            timeout: 请求超时时间（秒）
            max_file_lines: 单次审计的最大文件行数
        """
        self.base_url = (
            base_url
            or os.environ.get("VULNLENS_LLM_BASE_URL")
            or DEFAULT_BASE_URL
        )
        self.model = (
            model
            or os.environ.get("VULNLENS_LLM_MODEL")
            or DEFAULT_MODEL
        )
        self.timeout = timeout
        self.max_file_lines = max_file_lines

    def _call_ollama(self, prompt: str, system: str = SYSTEM_PROMPT) -> Optional[str]:
        """调用 Ollama API 进行推理

        Args:
            prompt: 用户提示词
            system: 系统提示词

        Returns:
            LLM 返回的文本内容，失败时返回 None
        """
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "options": {
                "temperature": 0.1,  # 低温度以获得更确定的分析结果
                "num_predict": 4096,
            },
        }

        try:
            response = requests.post(
                url,
                json=payload,
                timeout=self.timeout,
            )
            response.raise_for_status()
            data = response.json()
            return data.get("message", {}).get("content", "")
        except requests.exceptions.ConnectionError:
            # Ollama 服务未运行
            return None
        except requests.exceptions.Timeout:
            # 请求超时
            return None
        except requests.exceptions.HTTPError:
            # HTTP 错误（如模型不存在）
            return None
        except (json.JSONDecodeError, KeyError):
            # 响应解析失败
            return None

    def _parse_vulnerabilities(
        self, response_text: str, file_path: str, lines: list[str]
    ) -> list[Vulnerability]:
        """解析 LLM 返回的漏洞 JSON

        尝试从 LLM 响应中提取 JSON 格式的漏洞列表，
        容错处理各种格式问题。

        Args:
            response_text: LLM 原始响应文本
            file_path: 文件路径
            lines: 文件行列表（用于提取代码片段）

        Returns:
            解析出的漏洞列表
        """
        vulnerabilities: list[Vulnerability] = []

        if not response_text:
            return vulnerabilities

        # 尝试提取 JSON 内容（LLM 可能返回 Markdown 包裹的 JSON）
        json_text = response_text.strip()
        if "```json" in json_text:
            json_text = json_text.split("```json", 1)[1]
            json_text = json_text.split("```", 1)[0]
        elif "```" in json_text:
            json_text = json_text.split("```", 1)[1]
            json_text = json_text.split("```", 1)[0]

        json_text = json_text.strip()

        # 移除可能的尾部逗号（常见 JSON 格式问题）
        import re
        json_text = re.sub(r',\s*([}\]])', r'\1', json_text)

        try:
            vuln_list = json.loads(json_text)
        except json.JSONDecodeError:
            # JSON 解析失败，返回空列表
            return vulnerabilities

        if not isinstance(vuln_list, list):
            return vulnerabilities

        for item in vuln_list:
            if not isinstance(item, dict):
                continue

            try:
                # 映射严重等级
                severity_str = item.get("severity", "medium").lower()
                severity_map = {
                    "critical": Severity.CRITICAL,
                    "high": Severity.HIGH,
                    "medium": Severity.MEDIUM,
                    "low": Severity.LOW,
                    "info": Severity.INFO,
                }
                severity = severity_map.get(severity_str, Severity.MEDIUM)

                # 映射漏洞类别
                category_str = item.get("category", "other").lower()
                category_map = {cat.value: cat for cat in VulnerabilityCategory}
                category = category_map.get(category_str, VulnerabilityCategory.OTHER)

                # 提取行号
                line_start = int(item.get("line_start", 1))
                line_end = int(item.get("line_end", line_start))

                # 提取代码片段
                snippet_start = max(0, line_start - 3)
                snippet_end = min(len(lines), line_end + 2)
                snippet = "\n".join(lines[snippet_start:snippet_end])

                vuln = Vulnerability(
                    rule_id=f"VL-LLM-{len(vulnerabilities) + 1:03d}",
                    title=item.get("title", "LLM 检测到潜在漏洞"),
                    description=item.get("description", ""),
                    severity=severity,
                    category=category,
                    location=SourceLocation(
                        file_path=file_path,
                        line_start=line_start,
                        line_end=line_end,
                        snippet=snippet,
                    ),
                    fix_suggestion=item.get("fix_suggestion"),
                    source="llm",
                    confidence=float(item.get("confidence", 0.7)),
                )
                vulnerabilities.append(vuln)
            except (ValueError, TypeError, KeyError):
                # 单条解析失败，跳过
                continue

        return vulnerabilities

    def audit_file(self, file_path: str, language: str = "python") -> ScanResult:
        """对单个文件进行 LLM 安全审计

        Args:
            file_path: 文件路径
            language: 编程语言

        Returns:
            ScanResult: 审计结果
        """
        start_time = time.time()
        result = ScanResult(target_path=file_path, llm_enabled=True)

        path = Path(file_path).resolve()
        if not path.exists():
            result.scan_duration = time.time() - start_time
            return result

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            result.scan_duration = time.time() - start_time
            return result

        if not content.strip():
            result.scan_duration = time.time() - start_time
            return result

        lines = content.splitlines()
        result.files_scanned = 1

        # 文件过大时分段审计
        if len(lines) > self.max_file_lines:
            chunks = self._split_code(content, lines)
            for chunk_lines, chunk_content in chunks:
                prompt = build_audit_prompt(
                    file_path=str(path.name),
                    language=language,
                    code=chunk_content,
                )
                response = self._call_ollama(prompt)
                vulns = self._parse_vulnerabilities(
                    response, str(path.name), lines
                )
                for v in vulns:
                    result.add(v)
        else:
            prompt = build_audit_prompt(
                file_path=str(path.name),
                language=language,
                code=content,
            )
            response = self._call_ollama(prompt)
            vulns = self._parse_vulnerabilities(
                response, str(path.name), lines
            )
            for v in vulns:
                result.add(v)

        result.scan_duration = time.time() - start_time
        return result

    def _split_code(
        self, content: str, lines: list[str]
    ) -> list[tuple[list[str], str]]:
        """将大文件按函数/类分块

        以函数定义为分界点，将代码拆分为多个审计块，
        每块不超过 max_file_lines 行。

        Args:
            content: 完整文件内容
            lines: 文件行列表

        Returns:
            分块列表，每项为 (行列表, 内容字符串)
        """
        chunks: list[tuple[list[str], str]] = []
        current_start = 0

        for i, line in enumerate(lines):
            # Python 函数/类定义作为分块点
            stripped = line.strip()
            if stripped.startswith(("def ", "class ", "async def ")) and i > current_start:
                chunk_lines = lines[current_start:i]
                chunk_content = "\n".join(chunk_lines)
                if chunk_content.strip():
                    chunks.append((chunk_lines, chunk_content))
                current_start = i

        # 添加最后一个块
        if current_start < len(lines):
            chunk_lines = lines[current_start:]
            chunk_content = "\n".join(chunk_lines)
            if chunk_content.strip():
                chunks.append((chunk_lines, chunk_content))

        # 如果没有合适的分块点，按固定大小切分
        if not chunks:
            for i in range(0, len(lines), self.max_file_lines):
                chunk_lines = lines[i : i + self.max_file_lines]
                chunks.append((chunk_lines, "\n".join(chunk_lines)))

        return chunks

    def audit_cross_function(
        self, file_path: str, functions_code: str
    ) -> ScanResult:
        """跨函数漏洞链分析

        分析多个函数之间的数据流和潜在安全风险。

        Args:
            file_path: 文件路径
            functions_code: 多个函数的代码

        Returns:
            ScanResult: 审计结果
        """
        start_time = time.time()
        result = ScanResult(target_path=file_path, llm_enabled=True)
        lines = functions_code.splitlines()

        prompt = build_cross_function_prompt(
            file_path=file_path,
            functions_code=functions_code,
        )
        response = self._call_ollama(prompt)
        vulns = self._parse_vulnerabilities(response, file_path, lines)
        for v in vulns:
            result.add(v)

        result.scan_duration = time.time() - start_time
        return result

    def is_available(self) -> bool:
        """检查 Ollama 服务是否可用

        Returns:
            True 如果 Ollama 服务正常运行
        """
        try:
            response = requests.get(
                f"{self.base_url}/api/tags",
                timeout=5,
            )
            return response.status_code == 200
        except requests.exceptions.RequestException:
            return False
