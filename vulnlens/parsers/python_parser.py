"""
VulnLens Python 代码解析器

基于 AST（抽象语法树）的 Python 代码深度解析模块，
提取函数定义、导入关系、字符串常量等安全相关信息。
"""

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class FunctionInfo:
    """函数信息"""
    name: str                           # 函数名
    line_start: int                     # 起始行号
    line_end: int                       # 结束行号
    args: list[str]                     # 参数列表
    decorators: list[str]               # 装饰器列表
    source_code: str                    # 函数源代码
    calls: list[str] = field(default_factory=list)  # 函数内调用的其他函数


@dataclass
class ImportInfo:
    """导入信息"""
    module: str                         # 模块名
    names: list[str]                    # 导入的名称列表
    line: int                           # 行号
    is_from_import: bool                # 是否为 from ... import


@dataclass
class PythonAnalysisResult:
    """Python 代码分析结果"""
    file_path: str
    functions: list[FunctionInfo] = field(default_factory=list)
    imports: list[ImportInfo] = field(default_factory=list)
    string_constants: list[tuple[int, str]] = field(default_factory=list)  # (行号, 字符串)
    has_dangerous_imports: bool = False
    errors: list[str] = field(default_factory=list)


# 危险模块列表（常用于安全审计）
DANGEROUS_MODULES: set[str] = {
    "os", "subprocess", "pickle", "shelve", "marshal",
    "eval", "exec", "compile", "ctypes",
    "socket", "http.server", "xml.etree.ElementTree",
    "yaml", "crypt", "hashlib",
}


class PythonParser:
    """Python AST 解析器

    使用 Python 标准库 ast 模块解析源代码，
    提取安全审计所需的结构化信息。
    """

    def parse_file(self, file_path: str) -> PythonAnalysisResult:
        """解析 Python 文件

        Args:
            file_path: 文件路径

        Returns:
            PythonAnalysisResult: 解析结果
        """
        result = PythonAnalysisResult(file_path=file_path)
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
    ) -> PythonAnalysisResult:
        """解析 Python 源代码字符串

        Args:
            source: Python 源代码
            file_path: 用于标识的文件路径

        Returns:
            PythonAnalysisResult: 解析结果
        """
        result = PythonAnalysisResult(file_path=file_path)
        lines = source.splitlines()

        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError as e:
            result.errors.append(f"语法错误: {e}")
            return result

        # 遍历 AST 顶层节点（不使用 ast.walk 避免重复提取类方法）
        for node in ast.iter_child_nodes(tree):
            # 提取顶层函数定义
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                func_info = self._extract_function(node, lines)
                result.functions.append(func_info)

            # 提取类中的方法
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                        func_info = self._extract_function(item, lines)
                        result.functions.append(func_info)

            # 提取导入语句
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    result.imports.append(
                        ImportInfo(
                            module=alias.name,
                            names=[alias.asname or alias.name],
                            line=node.lineno,
                            is_from_import=False,
                        )
                    )
                    if alias.name.split(".")[0] in DANGEROUS_MODULES:
                        result.has_dangerous_imports = True

            elif isinstance(node, ast.ImportFrom):
                names = [alias.name for alias in node.names if alias.name]
                result.imports.append(
                    ImportInfo(
                        module=node.module or "",
                        names=names,
                        line=node.lineno,
                        is_from_import=True,
                    )
                )
                if node.module and node.module.split(".")[0] in DANGEROUS_MODULES:
                    result.has_dangerous_imports = True

            # 提取字符串常量
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if hasattr(node, "lineno") and node.value.strip():
                    result.string_constants.append(
                        (node.lineno, node.value)
                    )

        return result

    def _extract_function(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef, lines: list[str]
    ) -> FunctionInfo:
        """从 AST 节点提取函数信息

        Args:
            node: 函数定义 AST 节点
            lines: 源代码行列表

        Returns:
            FunctionInfo: 函数信息
        """
        # 提取参数名
        args = []
        for arg in node.args.args:
            args.append(arg.arg)

        # 提取装饰器名
        decorators = []
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Name):
                decorators.append(decorator.id)
            elif isinstance(decorator, ast.Attribute):
                decorators.append(ast.dump(decorator))

        # 提取函数内调用的函数名
        calls = []
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                if isinstance(child.func, ast.Name):
                    calls.append(child.func.id)
                elif isinstance(child.func, ast.Attribute):
                    calls.append(child.func.attr)

        # 提取函数源代码
        line_start = node.lineno
        line_end = node.end_lineno or line_start
        source_code = "\n".join(lines[line_start - 1 : line_end])

        return FunctionInfo(
            name=node.name,
            line_start=line_start,
            line_end=line_end,
            args=args,
            decorators=decorators,
            source_code=source_code,
            calls=calls,
        )
