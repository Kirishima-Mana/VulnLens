"""
VulnLens 扫描引擎单元测试

测试规则扫描引擎的核心功能，包括文件遍历、
规则匹配和结果收集。
"""

import os
import tempfile
from pathlib import Path

import pytest

from vulnlens.scanner.engine import ScanEngine, SUPPORTED_EXTENSIONS, IGNORED_DIRS
from vulnlens.models.vulnerability import Severity, VulnerabilityCategory


class TestScanEngine:
    """扫描引擎测试类"""

    def _create_temp_file(self, content: str, suffix: str = ".py") -> str:
        """创建临时文件用于测试"""
        tmpdir = tempfile.mkdtemp()
        file_path = os.path.join(tmpdir, f"test_file{suffix}")
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        return tmpdir

    # ---- 基本功能测试 ----

    def test_scan_empty_directory(self):
        """测试扫描空目录"""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = ScanEngine(target_path=tmpdir)
            result = engine.scan()
            assert result.total_count == 0
            assert result.files_scanned == 0

    def test_scan_nonexistent_path(self):
        """测试扫描不存在的路径"""
        engine = ScanEngine(target_path="/nonexistent/path/xyz")
        result = engine.scan()
        assert result.total_count == 0
        assert result.files_scanned == 0

    def test_scan_non_code_file(self):
        """测试扫描非代码文件（应被跳过）"""
        with tempfile.TemporaryDirectory() as tmpdir:
            # 创建一个 .txt 文件（不被扫描）
            txt_file = Path(tmpdir) / "readme.txt"
            txt_file.write_text("password = 'secret123'", encoding="utf-8")

            engine = ScanEngine(target_path=tmpdir)
            result = engine.scan()
            assert result.files_scanned == 0

    # ---- SQL 注入检测测试 ----

    def test_detect_sql_injection_fstring(self):
        """测试检测 f-string SQL 注入"""
        code = '''
import sqlite3

def get_user(user_id):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return cursor.fetchone()
'''
        tmpdir = self._create_temp_file(code)
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()

        # 应检测到 SQL 注入
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("SQL" in t for t in vuln_titles), f"未检测到 SQL 注入，发现: {vuln_titles}"

    def test_detect_sql_injection_percent_format(self):
        """测试检测 % 格式化 SQL 注入"""
        code = '''
import sqlite3

def search(keyword):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE name LIKE '%s'" % keyword
    cursor.execute(query)
    return cursor.fetchall()
'''
        tmpdir = self._create_temp_file(code)
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("SQL" in t for t in vuln_titles)

    # ---- 命令注入检测测试 ----

    def test_detect_command_injection_os_system(self):
        """测试检测 os.system 命令注入"""
        code = '''
import os

def ping_host(host):
    os.system(f"ping -c 3 {host}")
'''
        tmpdir = self._create_temp_file(code)
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("命令注入" in t for t in vuln_titles)

    def test_detect_command_injection_subprocess(self):
        """测试检测 subprocess 命令注入"""
        code = '''
import subprocess

def run_command(cmd):
    subprocess.call(cmd, shell=True)
'''
        tmpdir = self._create_temp_file(code)
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("命令注入" in t for t in vuln_titles)

    # ---- 硬编码密钥检测测试 ----

    def test_detect_hardcoded_password(self):
        """测试检测硬编码密码"""
        code = '''
# 数据库连接配置
DB_PASSWORD = "SuperSecret123!"
API_KEY = "sk-abc123def456ghi789"
'''
        tmpdir = self._create_temp_file(code)
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("硬编码" in t for t in vuln_titles)

    # ---- 弱哈希算法检测测试 ----

    def test_detect_weak_hash_md5(self):
        """测试检测 MD5 弱哈希算法"""
        code = '''
import hashlib

def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
'''
        tmpdir = self._create_temp_file(code)
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("弱哈希" in t for t in vuln_titles)

    # ---- 调试模式检测测试 ----

    def test_detect_debug_mode(self):
        """测试检测调试模式开启"""
        code = '''
# Flask 应用配置
app.debug = True
DEBUG = True
'''
        tmpdir = self._create_temp_file(code)
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("调试" in t for t in vuln_titles)

    # ---- 不安全反序列化检测测试 ----

    def test_detect_pickle_deserialization(self):
        """测试检测 pickle 不安全反序列化"""
        code = '''
import pickle

def load_data(file_path):
    with open(file_path, 'rb') as f:
        return pickle.load(f)
'''
        tmpdir = self._create_temp_file(code)
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("反序列化" in t for t in vuln_titles)

    # ---- JavaScript 检测测试 ----

    def test_detect_js_xss_innerhtml(self):
        """测试检测 JavaScript XSS (innerHTML)"""
        code = '''
function displayInput(input) {
    document.getElementById('output').innerHTML = input;
}
'''
        tmpdir = self._create_temp_file(code, suffix=".js")
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("XSS" in t for t in vuln_titles)

    def test_detect_js_eval(self):
        """测试检测 JavaScript eval() 使用"""
        code = '''
function calculate(expr) {
    return eval(expr);
}
'''
        tmpdir = self._create_temp_file(code, suffix=".js")
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("eval" in t for t in vuln_titles)

    def test_detect_js_cors_wildcard(self):
        """测试检测不安全的 CORS 配置"""
        code = '''
const corsOptions = {
    origin: '*',
    credentials: true,
};
'''
        tmpdir = self._create_temp_file(code, suffix=".js")
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()
        vuln_titles = [v.title for v in result.vulnerabilities]
        assert any("CORS" in t for t in vuln_titles)

    # ---- 忽略目录测试 ----

    def test_ignored_directories(self):
        """测试忽略 .git、__pycache__ 等目录"""
        with tempfile.TemporaryDirectory() as tmpdir:
            # 在 .git 目录中创建含漏洞的文件（应被忽略）
            git_dir = Path(tmpdir) / ".git"
            git_dir.mkdir()
            (git_dir / "config.py").write_text(
                "password = 'should_be_ignored'", encoding="utf-8"
            )

            engine = ScanEngine(target_path=tmpdir)
            result = engine.scan()
            assert result.files_scanned == 0

    # ---- 严重等级过滤测试 ----

    def test_severity_threshold_filtering(self):
        """测试严重等级过滤"""
        code = '''
import os
os.system("ls")  # 命令注入 CRITICAL
DEBUG = True      # 调试模式 HIGH
import tempfile
tempfile.mktemp()  # 临时文件 MEDIUM
'''
        tmpdir = self._create_temp_file(code)

        # 仅报告 CRITICAL
        engine = ScanEngine(target_path=tmpdir, severity_threshold=Severity.CRITICAL)
        result = engine.scan()
        for v in result.vulnerabilities:
            assert v.severity == Severity.CRITICAL

    # ---- 单文件扫描测试 ----

    def test_scan_single_file(self):
        """测试扫描单个文件"""
        with tempfile.NamedTemporaryFile(
            suffix=".py", mode="w", encoding="utf-8", delete=False
        ) as f:
            f.write("password = 'test123'\n")
            file_path = f.name

        try:
            engine = ScanEngine(target_path=os.path.dirname(file_path))
            result = engine.scan_file(file_path)
            assert result.files_scanned == 1
        finally:
            os.unlink(file_path)

    # ---- 扫描结果统计测试 ----

    def test_scan_result_statistics(self):
        """测试扫描结果统计功能"""
        code = '''
import os
os.system("rm -rf /")
password = "secret"
DEBUG = True
'''
        tmpdir = self._create_temp_file(code)
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()

        assert result.total_count > 0
        assert result.files_scanned == 1
        assert result.scan_duration > 0

        # 测试按严重等级统计
        by_severity = result.by_severity
        assert sum(by_severity.values()) == result.total_count

        # 测试按类别统计
        by_category = result.by_category
        assert sum(by_category.values()) == result.total_count

    # ---- JSON 输出测试 ----

    def test_scan_result_to_dict(self):
        """测试扫描结果 JSON 序列化"""
        code = "password = 'test123'\n"
        tmpdir = self._create_temp_file(code)
        engine = ScanEngine(target_path=tmpdir)
        result = engine.scan()

        data = result.to_dict()
        assert "target" in data
        assert "total_vulnerabilities" in data
        assert "vulnerabilities" in data
        assert isinstance(data["vulnerabilities"], list)
