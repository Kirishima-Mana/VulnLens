"""
VulnLens 代码解析器单元测试

测试 Python、JavaScript 和通用代码解析器的功能。
"""

import tempfile
import os

import pytest

from vulnlens.parsers.python_parser import PythonParser
from vulnlens.parsers.js_parser import JavaScriptParser
from vulnlens.parsers.generic_parser import GenericParser


class TestPythonParser:
    """Python 解析器测试"""

    def test_parse_simple_function(self):
        """测试解析简单函数"""
        code = '''
def hello(name):
    print(f"Hello, {name}")
'''
        parser = PythonParser()
        result = parser.parse_source(code)
        assert len(result.functions) == 1
        assert result.functions[0].name == "hello"
        assert result.functions[0].args == ["name"]

    def test_parse_async_function(self):
        """测试解析异步函数"""
        code = '''
async def fetch_data(url):
    import aiohttp
    async with aiohttp.ClientSession() as session:
        return await session.get(url)
'''
        parser = PythonParser()
        result = parser.parse_source(code)
        assert len(result.functions) == 1
        assert result.functions[0].name == "fetch_data"

    def test_parse_class_methods(self):
        """测试解析类方法"""
        code = '''
class UserService:
    def __init__(self, db):
        self.db = db

    def get_user(self, user_id):
        return self.db.query(User).get(user_id)
'''
        parser = PythonParser()
        result = parser.parse_source(code)
        names = [f.name for f in result.functions]
        assert "__init__" in names
        assert "get_user" in names

    def test_parse_imports(self):
        """测试解析导入语句"""
        code = '''
import os
import subprocess
from flask import Flask, request
from pathlib import Path
'''
        parser = PythonParser()
        result = parser.parse_source(code)
        assert len(result.imports) >= 4
        assert result.has_dangerous_imports is True  # os 和 subprocess

    def test_parse_safe_imports(self):
        """测试解析安全的导入语句"""
        code = '''
import json
from datetime import datetime
from collections import defaultdict
'''
        parser = PythonParser()
        result = parser.parse_source(code)
        assert result.has_dangerous_imports is False

    def test_parse_syntax_error(self):
        """测试解析语法错误的代码"""
        code = "def broken(:\n    pass"
        parser = PythonParser()
        result = parser.parse_source(code)
        assert len(result.errors) > 0

    def test_parse_file(self):
        """测试解析实际文件"""
        with tempfile.NamedTemporaryFile(
            suffix=".py", mode="w", encoding="utf-8", delete=False
        ) as f:
            f.write("def test_func():\n    pass\n")
            file_path = f.name

        try:
            parser = PythonParser()
            result = parser.parse_file(file_path)
            assert len(result.functions) == 1
        finally:
            os.unlink(file_path)

    def test_parse_nonexistent_file(self):
        """测试解析不存在的文件"""
        parser = PythonParser()
        result = parser.parse_file("/nonexistent/file.py")
        assert len(result.errors) > 0

    def test_extract_function_calls(self):
        """测试提取函数内调用"""
        code = '''
def process(data):
    cleaned = sanitize(data)
    result = transform(cleaned)
    return result
'''
        parser = PythonParser()
        result = parser.parse_source(code)
        assert len(result.functions) == 1
        assert "sanitize" in result.functions[0].calls
        assert "transform" in result.functions[0].calls


class TestJavaScriptParser:
    """JavaScript 解析器测试"""

    def test_parse_function_declaration(self):
        """测试解析函数声明"""
        code = '''
function handleClick(event) {
    console.log(event);
}
'''
        parser = JavaScriptParser()
        result = parser.parse_source(code)
        assert any(f.name == "handleClick" for f in result.functions)

    def test_parse_arrow_function(self):
        """测试解析箭头函数"""
        code = '''
const processData = (data) => {
    return data.map(item => item.value);
};
'''
        parser = JavaScriptParser()
        result = parser.parse_source(code)
        assert any(f.name == "processData" for f in result.functions)

    def test_detect_dom_operations(self):
        """测试检测 DOM 操作"""
        code = '''
document.getElementById('output').innerHTML = userInput;
document.write('<h1>Hello</h1>');
'''
        parser = JavaScriptParser()
        result = parser.parse_source(code)
        assert len(result.dom_operations) >= 1

    def test_detect_eval_usage(self):
        """测试检测 eval 使用"""
        code = '''
function calculate(expr) {
    return eval(expr);
}
'''
        parser = JavaScriptParser()
        result = parser.parse_source(code)
        assert len(result.eval_usage) >= 1


class TestGenericParser:
    """通用解析器测试"""

    def test_detect_hardcoded_secrets(self):
        """测试检测硬编码密钥"""
        code = '''
password = "SuperSecret123!"
api_key: "sk-abc123def456"
'''
        parser = GenericParser()
        result = parser.parse_source(code)
        assert len(result.hardcoded_secrets) >= 1

    def test_detect_urls(self):
        """测试检测 URL"""
        code = '''
API_URL = "https://api.example.com/v1"
DOCS = "http://docs.example.org"
'''
        parser = GenericParser()
        result = parser.parse_source(code)
        assert len(result.urls) >= 2

    def test_extract_comments(self):
        """测试提取注释"""
        code = '''
# This is a Python comment
// This is a JS comment
var x = 1;
'''
        parser = GenericParser()
        result = parser.parse_source(code)
        assert len(result.comments) >= 1

    def test_parse_file(self):
        """测试解析实际文件"""
        with tempfile.NamedTemporaryFile(
            suffix=".py", mode="w", encoding="utf-8", delete=False
        ) as f:
            f.write("# API Key\napi_key = 'test-secret-key-12345'\n")
            file_path = f.name

        try:
            parser = GenericParser()
            result = parser.parse_file(file_path, comment_style="#")
            assert len(result.hardcoded_secrets) >= 1
        finally:
            os.unlink(file_path)
