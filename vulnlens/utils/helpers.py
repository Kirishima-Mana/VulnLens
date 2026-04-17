"""
VulnLens 工具函数

提供文件类型识别、路径处理等通用辅助功能。
"""

import os
from pathlib import Path
from typing import Optional


# 文件扩展名到语言的映射
EXTENSION_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".cpp": "cpp",
    ".h": "c",
    ".hpp": "cpp",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".swift": "swift",
    ".kt": "kotlin",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".xml": "xml",
    ".html": "html",
    ".css": "css",
}


def get_language(file_path: str) -> Optional[str]:
    """根据文件扩展名判断编程语言

    Args:
        file_path: 文件路径

    Returns:
        语言名称，未知则返回 None
    """
    ext = Path(file_path).suffix.lower()
    return EXTENSION_LANGUAGE_MAP.get(ext)


def should_scan(file_path: str) -> bool:
    """判断文件是否应该被扫描

    排除二进制文件、媒体文件、锁文件等。

    Args:
        file_path: 文件路径

    Returns:
        是否应该扫描
    """
    path = Path(file_path)

    # 不扫描的扩展名
    skip_extensions = {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg",
        ".mp3", ".mp4", ".avi", ".mov", ".wav",
        ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar",
        ".pdf", ".doc", ".docx", ".xls", ".xlsx",
        ".pyc", ".pyo", ".class", ".o", ".so", ".dll", ".exe",
        ".woff", ".woff2", ".ttf", ".eot",
    }

    # 检查完整扩展名（如 .min.js）
    full_suffix = "".join(path.suffixes[-2:]).lower()
    if full_suffix in {".min.js", ".min.css"}:
        return False

    if path.suffix.lower() in skip_extensions:
        return False

    # 跳过 lock 文件
    name_lower = path.name.lower()
    if name_lower.endswith("-lock.json") or name_lower.endswith(".lock"):
        return False

    return True


def count_lines(file_path: str) -> int:
    """统计文件行数

    Args:
        file_path: 文件路径

    Returns:
        文件行数，失败返回 0
    """
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            return sum(1 for _ in f)
    except (OSError, PermissionError):
        return 0


def format_duration(seconds: float) -> str:
    """格式化时间持续时间

    Args:
        seconds: 秒数

    Returns:
        格式化的时间字符串
    """
    if seconds < 1:
        return f"{seconds * 1000:.0f}ms"
    elif seconds < 60:
        return f"{seconds:.1f}s"
    else:
        minutes = int(seconds // 60)
        secs = seconds % 60
        return f"{minutes}m {secs:.0f}s"


def truncate_string(s: str, max_length: int = 200) -> str:
    """截断过长字符串

    Args:
        s: 原始字符串
        max_length: 最大长度

    Returns:
        截断后的字符串
    """
    if len(s) <= max_length:
        return s
    return s[: max_length - 3] + "..."


def safe_relative_path(file_path: str, base_path: str) -> str:
    """安全地获取相对路径

    Args:
        file_path: 文件路径
        base_path: 基准路径

    Returns:
        相对路径，失败则返回原路径
    """
    try:
        return str(Path(file_path).relative_to(base_path))
    except ValueError:
        return file_path
