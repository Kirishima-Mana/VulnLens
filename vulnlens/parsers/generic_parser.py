"""
VulnLens 通用代码解析器

对不支持 AST 解析的文件类型，使用通用的文本模式匹配
提取安全相关信息（如硬编码密钥、URL、注释等）。
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class GenericAnalysisResult:
    """通用代码分析结果"""
    file_path: str
    hardcoded_secrets: list[tuple[int, str]] = field(default_factory=list)
    urls: list[tuple[int, str]] = field(default_factory=list)
    comments: list[tuple[int, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class GenericParser:
    """通用代码解析器

    使用正则表达式提取通用的安全相关信息，
    适用于任何文本文件。
    """

    # 硬编码密钥/密码模式
    _secret_pattern = re.compile(
        r'(?:password|passwd|pwd|secret|api_key|apikey|token|'
        r'access_key|private_key|auth_token)\s*[:=]\s*["\'][^"\']{4,}["\']',
        re.IGNORECASE,
    )

    # URL 模式
    _url_pattern = re.compile(
        r'https?://[^\s"\'<>]+',
        re.IGNORECASE,
    )

    # 注释模式（单行）
    _comment_patterns = {
        "#": re.compile(r'^\s*#\s*(.*)$', re.MULTILINE),       # Python / Shell
        "//": re.compile(r'^\s*//\s*(.*)$', re.MULTILINE),     # JS / Java / C
        "--": re.compile(r'^\s*--\s*(.*)$', re.MULTILINE),     # SQL / Lua
    }

    def parse_file(
        self,
        file_path: str,
        comment_style: Optional[str] = None,
    ) -> GenericAnalysisResult:
        """解析通用文本文件

        Args:
            file_path: 文件路径
            comment_style: 注释风格（'#', '//', '--'），None 则全部尝试

        Returns:
            GenericAnalysisResult: 解析结果
        """
        result = GenericAnalysisResult(file_path=file_path)
        path = Path(file_path)

        if not path.exists():
            result.errors.append(f"文件不存在: {file_path}")
            return result

        try:
            source = path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError) as e:
            result.errors.append(f"文件读取失败: {e}")
            return result

        return self.parse_source(source, file_path, comment_style)

    def parse_source(
        self,
        source: str,
        file_path: str = "<string>",
        comment_style: Optional[str] = None,
    ) -> GenericAnalysisResult:
        """解析源代码字符串

        Args:
            source: 源代码文本
            file_path: 文件路径标识
            comment_style: 注释风格

        Returns:
            GenericAnalysisResult: 解析结果
        """
        result = GenericAnalysisResult(file_path=file_path)
        lines = source.splitlines()

        # 检测硬编码密钥
        for match in self._secret_pattern.finditer(source):
            line = source[:match.start()].count("\n") + 1
            result.hardcoded_secrets.append((line, match.group(0).strip()))

        # 检测 URL
        for match in self._url_pattern.finditer(source):
            line = source[:match.start()].count("\n") + 1
            result.urls.append((line, match.group(0)))

        # 提取注释
        if comment_style and comment_style in self._comment_patterns:
            patterns = [self._comment_patterns[comment_style]]
        else:
            patterns = list(self._comment_patterns.values())

        seen_comments: set[str] = set()
        for pattern in patterns:
            for match in pattern.finditer(source):
                comment_text = match.group(1).strip()
                if comment_text and comment_text not in seen_comments:
                    line = source[:match.start()].count("\n") + 1
                    result.comments.append((line, comment_text))
                    seen_comments.add(comment_text)

        return result
