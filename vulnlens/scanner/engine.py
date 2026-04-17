"""
VulnLens 规则扫描引擎

核心扫描调度模块，负责协调文件遍历、规则匹配和结果收集。
支持 Python 和 JavaScript 的静态规则扫描。
"""

import os
import time
from pathlib import Path
from typing import Optional

from vulnlens.models.vulnerability import (
    Severity,
    SourceLocation,
    Vulnerability,
    ScanResult,
    VulnerabilityCategory,
)
from vulnlens.scanner.rules import SecurityRule, get_rules_for_file


# 支持的文件扩展名与语言映射
SUPPORTED_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
}

# 默认忽略的目录名
IGNORED_DIRS: set[str] = {
    ".git", "__pycache__", "node_modules", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
    ".eggs", ".idea", ".vscode",
}


class ScanEngine:
    """规则扫描引擎

    遍历目标目录中的源代码文件，使用预定义的安全规则
    进行模式匹配，检测潜在的安全漏洞。
    """

    def __init__(
        self,
        target_path: str,
        ignored_dirs: Optional[set[str]] = None,
        severity_threshold: Severity = Severity.LOW,
    ) -> None:
        """初始化扫描引擎

        Args:
            target_path: 要扫描的目标路径
            ignored_dirs: 自定义忽略的目录名集合
            severity_threshold: 最低报告严重等级
        """
        self.target_path = Path(target_path).resolve()
        self.ignored_dirs = IGNORED_DIRS | (ignored_dirs or set())
        self.severity_threshold = severity_threshold

        # 严重等级排序，用于阈值过滤
        self._severity_order: dict[Severity, int] = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }

    def _should_report(self, severity: Severity) -> bool:
        """判断漏洞严重等级是否达到报告阈值"""
        return self._severity_order.get(severity, 0) >= self._severity_order.get(
            self.severity_threshold, 0
        )

    def scan(self) -> ScanResult:
        """执行完整扫描

        遍历目标目录，对每个支持的文件应用相应的安全规则，
        返回汇总的扫描结果。

        Returns:
            ScanResult: 包含所有检测到的漏洞的扫描结果
        """
        start_time = time.time()
        result = ScanResult(target_path=str(self.target_path))

        if not self.target_path.exists():
            result.scan_duration = time.time() - start_time
            return result

        # 遍历目录树
        for root, dirs, files in os.walk(self.target_path):
            # 过滤忽略的目录（原地修改 dirs 影响 os.walk 的遍历）
            dirs[:] = [d for d in dirs if d not in self.ignored_dirs]

            for filename in files:
                file_path = Path(root) / filename
                ext = file_path.suffix.lower()

                if ext not in SUPPORTED_EXTENSIONS:
                    continue

                # 读取文件内容
                try:
                    content = file_path.read_text(encoding="utf-8", errors="ignore")
                except (OSError, PermissionError):
                    continue

                result.files_scanned += 1

                # 获取适用于该文件类型的规则
                applicable_rules = get_rules_for_file(ext)

                # 对每条规则进行匹配
                for rule in applicable_rules:
                    vulns = self._apply_rule(rule, content, file_path)
                    for vuln in vulns:
                        if self._should_report(vuln.severity):
                            result.add(vuln)

        result.scan_duration = time.time() - start_time
        return result

    def _apply_rule(
        self, rule: SecurityRule, content: str, file_path: Path
    ) -> list[Vulnerability]:
        """对文件内容应用单条安全规则

        使用正则表达式进行模式匹配，并为每个匹配项
        构造 Vulnerability 对象。

        Args:
            rule: 安全规则
            content: 文件内容
            file_path: 文件路径

        Returns:
            检测到的漏洞列表
        """
        vulnerabilities: list[Vulnerability] = []
        lines = content.splitlines()

        for match in rule.pattern.finditer(content):
            # 检查排除模式（减少误报）
            if rule.exclude_pattern and rule.exclude_pattern.search(match.group()):
                continue

            # 计算匹配所在的行号
            line_start = content[:match.start()].count("\n") + 1
            line_end = content[:match.end()].count("\n") + 1

            # 提取代码片段（上下文 ±2 行）
            snippet_start = max(0, line_start - 3)
            snippet_end = min(len(lines), line_end + 2)
            snippet = "\n".join(lines[snippet_start:snippet_end])

            # 获取相对路径（更易读）
            try:
                rel_path = file_path.relative_to(self.target_path)
            except ValueError:
                rel_path = file_path

            vuln = Vulnerability(
                rule_id=rule.rule_id,
                title=rule.title,
                description=rule.description,
                severity=rule.severity,
                category=rule.category,
                location=SourceLocation(
                    file_path=str(rel_path),
                    line_start=line_start,
                    line_end=line_end,
                    snippet=snippet,
                ),
                fix_suggestion=rule.fix_suggestion,
                references=rule.references,
                source="rule",
                confidence=0.8,  # 规则匹配默认置信度
            )
            vulnerabilities.append(vuln)

        return vulnerabilities

    def scan_file(self, file_path: str) -> ScanResult:
        """扫描单个文件

        Args:
            file_path: 文件路径

        Returns:
            ScanResult: 扫描结果
        """
        start_time = time.time()
        result = ScanResult(target_path=file_path)

        path = Path(file_path).resolve()
        if not path.exists() or path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            result.scan_duration = time.time() - start_time
            return result

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            result.scan_duration = time.time() - start_time
            return result

        result.files_scanned = 1
        applicable_rules = get_rules_for_file(path.suffix.lower())

        for rule in applicable_rules:
            vulns = self._apply_rule(rule, content, path)
            for vuln in vulns:
                if self._should_report(vuln.severity):
                    result.add(vuln)

        result.scan_duration = time.time() - start_time
        return result
