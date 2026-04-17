"""
VulnLens JavaScript 代码解析器

基于正则表达式的 JavaScript/TypeScript 代码解析模块，
提取函数定义、DOM 操作、eval 使用等安全相关信息。
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class JSFunctionInfo:
    """JavaScript 函数信息"""
    name: str                           # 函数名
    line_start: int                     # 起始行号
    line_end: int                       # 结束行号
    source_code: str                    # 函数源代码
    is_async: bool = False              # 是否为异步函数
    is_arrow: bool = False              # 是否为箭头函数


@dataclass
class JSAnalysisResult:
    """JavaScript 代码分析结果"""
    file_path: str
    functions: list[JSFunctionInfo] = field(default_factory=list)
    dom_operations: list[tuple[int, str]] = field(default_factory=list)  # (行号, 操作)
    eval_usage: list[int] = field(default_factory=list)                 # eval 使用行号
    dynamic_imports: list[tuple[int, str]] = field(default_factory=list) # (行号, 导入内容)
    string_constants: list[tuple[int, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class JavaScriptParser:
    """JavaScript/TypeScript 代码解析器

    使用正则表达式提取代码结构信息，
    为安全审计提供结构化数据。
    """

    # 函数定义模式
    _func_patterns = [
        # 普通函数: function name(...) { }
        re.compile(
            r'(?:async\s+)?function\s+(\w+)\s*\([^)]*\)\s*\{',
            re.MULTILINE,
        ),
        # 箭头函数: const name = (...) => {
        re.compile(
            r'(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\([^)]*\)\s*=>\s*\{',
            re.MULTILINE,
        ),
        # 箭头函数: const name = (...) => expression
        re.compile(
            r'(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\([^)]*\)\s*=>\s*[^{]',
            re.MULTILINE,
        ),
        # 方法定义: name(...) {
        re.compile(
            r'(\w+)\s*\([^)]*\)\s*\{',
            re.MULTILINE,
        ),
    ]

    # DOM 操作模式
    _dom_pattern = re.compile(
        r'\.(innerHTML|outerHTML|textContent|innerText|insertAdjacentHTML)\s*=|'
        r'document\.(write|writeln)\s*\(',
        re.IGNORECASE,
    )

    # eval 使用模式
    _eval_pattern = re.compile(
        r'\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*["\']',
        re.IGNORECASE,
    )

    def parse_file(self, file_path: str) -> JSAnalysisResult:
        """解析 JavaScript 文件

        Args:
            file_path: 文件路径

        Returns:
            JSAnalysisResult: 解析结果
        """
        result = JSAnalysisResult(file_path=file_path)
        path = Path(file_path)

        if not path.exists():
            result.errors.append(f"文件不存在: {file_path}")
            return result

        try:
            source = path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError) as e:
            result.errors.append(f"文件读取失败: {e}")
            return result

        return self.parse_source(source, file_path)

    def parse_source(
        self, source: str, file_path: str = "<string>"
    ) -> JSAnalysisResult:
        """解析 JavaScript 源代码字符串

        Args:
            source: JS 源代码
            file_path: 用于标识的文件路径

        Returns:
            JSAnalysisResult: 解析结果
        """
        result = JSAnalysisResult(file_path=file_path)
        lines = source.splitlines()

        # 提取函数定义
        for pattern in self._func_patterns:
            for match in pattern.finditer(source):
                name = match.group(1)
                line_start = source[:match.start()].count("\n") + 1

                # 检查是否为异步函数
                is_async = "async" in match.group(0)
                # 检查是否为箭头函数
                is_arrow = "=>" in match.group(0)

                # 简单估算函数结束行（花括号匹配）
                line_end = self._find_block_end(lines, line_start)

                # 提取函数源代码
                source_code = "\n".join(
                    lines[line_start - 1 : line_end]
                )

                func_info = JSFunctionInfo(
                    name=name,
                    line_start=line_start,
                    line_end=line_end,
                    source_code=source_code,
                    is_async=is_async,
                    is_arrow=is_arrow,
                )

                # 避免重复添加
                existing_names = [f.name for f in result.functions]
                if name not in existing_names:
                    result.functions.append(func_info)

        # 检测 DOM 操作
        for match in self._dom_pattern.finditer(source):
            line = source[:match.start()].count("\n") + 1
            result.dom_operations.append((line, match.group(0).strip()))

        # 检测 eval 使用
        for match in self._eval_pattern.finditer(source):
            line = source[:match.start()].count("\n") + 1
            result.eval_usage.append(line)

        return result

    def _find_block_end(self, lines: list[str], start_line: int) -> int:
        """简单花括号匹配，估算代码块结束行

        Args:
            lines: 源代码行列表
            start_line: 起始行号（1-indexed）

        Returns:
            估算的结束行号
        """
        depth = 0
        for i in range(start_line - 1, len(lines)):
            depth += lines[i].count("{") - lines[i].count("}")
            if depth <= 0 and i >= start_line - 1:
                return i + 1
        return len(lines)
