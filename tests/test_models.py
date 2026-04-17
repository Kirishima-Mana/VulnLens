"""
VulnLens 数据模型单元测试

测试漏洞数据模型和扫描结果的创建、统计和序列化。
"""

import pytest

from vulnlens.models.vulnerability import (
    Severity,
    VulnerabilityCategory,
    SourceLocation,
    Vulnerability,
    ScanResult,
)


class TestSeverity:
    """严重等级测试"""

    def test_severity_values(self):
        """测试严重等级枚举值"""
        assert Severity.CRITICAL.value == "critical"
        assert Severity.HIGH.value == "high"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.LOW.value == "low"
        assert Severity.INFO.value == "info"

    def test_severity_emoji(self):
        """测试严重等级 emoji"""
        assert Severity.CRITICAL.emoji == "🔴"
        assert Severity.HIGH.emoji == "🟠"
        assert Severity.MEDIUM.emoji == "🟡"
        assert Severity.LOW.emoji == "🔵"
        assert Severity.INFO.emoji == "⚪"


class TestSourceLocation:
    """源代码位置测试"""

    def test_basic_location(self):
        """测试基本位置信息"""
        loc = SourceLocation(file_path="app.py", line_start=10, line_end=12)
        assert str(loc) == "app.py:10"

    def test_location_with_column(self):
        """测试带列号的位置信息"""
        loc = SourceLocation(
            file_path="app.py", line_start=10, line_end=10, column_start=5
        )
        assert str(loc) == "app.py:10:5"


class TestVulnerability:
    """漏洞数据测试"""

    def _create_vulnerability(self, severity: Severity = Severity.HIGH) -> Vulnerability:
        """创建测试用漏洞对象"""
        return Vulnerability(
            rule_id="VL-P001",
            title="SQL 注入",
            description="检测到 SQL 注入风险",
            severity=severity,
            category=VulnerabilityCategory.INJECTION,
            location=SourceLocation(file_path="app.py", line_start=10, line_end=12),
            fix_suggestion="使用参数化查询",
            source="rule",
        )

    def test_vulnerability_creation(self):
        """测试漏洞对象创建"""
        vuln = self._create_vulnerability()
        assert vuln.rule_id == "VL-P001"
        assert vuln.title == "SQL 注入"
        assert vuln.severity == Severity.HIGH
        assert vuln.source == "rule"
        assert vuln.confidence == 1.0

    def test_vulnerability_str(self):
        """测试漏洞字符串表示"""
        vuln = self._create_vulnerability()
        text = str(vuln)
        assert "VL-P001" in text
        assert "SQL 注入" in text
        assert "HIGH" in text

    def test_vulnerability_with_references(self):
        """测试带参考链接的漏洞"""
        vuln = Vulnerability(
            rule_id="VL-P001",
            title="SQL 注入",
            description="描述",
            severity=Severity.CRITICAL,
            category=VulnerabilityCategory.INJECTION,
            location=SourceLocation(file_path="a.py", line_start=1, line_end=1),
            references=["https://owasp.org/sql-injection"],
        )
        assert len(vuln.references) == 1


class TestScanResult:
    """扫描结果测试"""

    def _create_vuln(self, severity: Severity, category: VulnerabilityCategory) -> Vulnerability:
        """创建测试漏洞"""
        return Vulnerability(
            rule_id="VL-TEST",
            title="测试漏洞",
            description="测试描述",
            severity=severity,
            category=category,
            location=SourceLocation(file_path="test.py", line_start=1, line_end=1),
        )

    def test_empty_result(self):
        """测试空结果"""
        result = ScanResult(target_path="/test")
        assert result.total_count == 0
        assert result.has_critical is False

    def test_add_vulnerability(self):
        """测试添加漏洞"""
        result = ScanResult(target_path="/test")
        vuln = self._create_vuln(Severity.HIGH, VulnerabilityCategory.INJECTION)
        result.add(vuln)
        assert result.total_count == 1

    def test_severity_summary(self):
        """测试严重等级统计"""
        result = ScanResult(target_path="/test")
        result.add(self._create_vuln(Severity.CRITICAL, VulnerabilityCategory.INJECTION))
        result.add(self._create_vuln(Severity.HIGH, VulnerabilityCategory.CRYPTO))
        result.add(self._create_vuln(Severity.CRITICAL, VulnerabilityCategory.INJECTION))

        by_severity = result.by_severity
        assert by_severity[Severity.CRITICAL] == 2
        assert by_severity[Severity.HIGH] == 1
        assert by_severity[Severity.MEDIUM] == 0

    def test_category_summary(self):
        """测试类别统计"""
        result = ScanResult(target_path="/test")
        result.add(self._create_vuln(Severity.HIGH, VulnerabilityCategory.INJECTION))
        result.add(self._create_vuln(Severity.HIGH, VulnerabilityCategory.INJECTION))
        result.add(self._create_vuln(Severity.MEDIUM, VulnerabilityCategory.CRYPTO))

        by_category = result.by_category
        assert by_category[VulnerabilityCategory.INJECTION] == 2
        assert by_category[VulnerabilityCategory.CRYPTO] == 1

    def test_has_critical(self):
        """测试严重漏洞检测"""
        result = ScanResult(target_path="/test")
        assert result.has_critical is False

        result.add(self._create_vuln(Severity.HIGH, VulnerabilityCategory.INJECTION))
        assert result.has_critical is False

        result.add(self._create_vuln(Severity.CRITICAL, VulnerabilityCategory.INJECTION))
        assert result.has_critical is True

    def test_merge_results(self):
        """测试合并扫描结果"""
        result1 = ScanResult(target_path="/test1")
        result1.add(self._create_vuln(Severity.HIGH, VulnerabilityCategory.INJECTION))
        result1.files_scanned = 5

        result2 = ScanResult(target_path="/test2")
        result2.add(self._create_vuln(Severity.CRITICAL, VulnerabilityCategory.CRYPTO))
        result2.files_scanned = 3

        result1.merge(result2)
        assert result1.total_count == 2
        assert result1.files_scanned == 8

    def test_to_dict(self):
        """测试 JSON 序列化"""
        result = ScanResult(target_path="/test")
        result.add(self._create_vuln(Severity.HIGH, VulnerabilityCategory.INJECTION))
        result.files_scanned = 10
        result.scan_duration = 1.5

        data = result.to_dict()
        assert data["target"] == "/test"
        assert data["total_vulnerabilities"] == 1
        assert data["files_scanned"] == 10
        assert data["scan_duration_seconds"] == 1.5
        assert len(data["vulnerabilities"]) == 1
        assert data["vulnerabilities"][0]["severity"] == "high"
