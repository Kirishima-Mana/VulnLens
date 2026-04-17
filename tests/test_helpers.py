"""
VulnLens 工具函数单元测试
"""

import pytest

from vulnlens.utils.helpers import (
    get_language,
    should_scan,
    count_lines,
    format_duration,
    truncate_string,
    safe_relative_path,
)


class TestGetLanguage:
    """语言识别测试"""

    def test_python(self):
        assert get_language("app.py") == "python"

    def test_javascript(self):
        assert get_language("app.js") == "javascript"

    def test_typescript(self):
        assert get_language("app.ts") == "typescript"

    def test_unknown(self):
        assert get_language("app.xyz") is None


class TestShouldScan:
    """文件过滤测试"""

    def test_python_file(self):
        assert should_scan("app.py") is True

    def test_image_file(self):
        assert should_scan("photo.png") is False

    def test_binary_file(self):
        assert should_scan("program.exe") is False

    def test_lock_file(self):
        assert should_scan("package-lock.json") is False


class TestFormatDuration:
    """时间格式化测试"""

    def test_milliseconds(self):
        assert format_duration(0.5) == "500ms"

    def test_seconds(self):
        assert format_duration(3.2) == "3.2s"

    def test_minutes(self):
        assert format_duration(125.5) == "2m 6s"


class TestTruncateString:
    """字符串截断测试"""

    def test_short_string(self):
        assert truncate_string("hello", 10) == "hello"

    def test_long_string(self):
        result = truncate_string("a" * 300, 200)
        assert len(result) == 200
        assert result.endswith("...")


class TestCountLines:
    """行数统计测试"""

    def test_count_lines(self, tmp_path):
        file = tmp_path / "test.txt"
        file.write_text("line1\nline2\nline3\n", encoding="utf-8")
        assert count_lines(str(file)) == 3

    def test_nonexistent_file(self):
        assert count_lines("/nonexistent/file.txt") == 0
