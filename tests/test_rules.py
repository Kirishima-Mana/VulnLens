"""
VulnLens 安全规则单元测试

测试内置安全规则的定义和匹配逻辑。
"""

import re

import pytest

from vulnlens.scanner.rules import (
    SecurityRule,
    ALL_RULES,
    PYTHON_RULES,
    JAVASCRIPT_RULES,
    get_rules_for_file,
    get_rule_by_id,
)


class TestSecurityRuleDefinitions:
    """安全规则定义测试"""

    def test_all_rules_have_unique_ids(self):
        """测试所有规则 ID 唯一"""
        rule_ids = [rule.rule_id for rule in ALL_RULES]
        assert len(rule_ids) == len(set(rule_ids)), "存在重复的规则 ID"

    def test_all_rules_have_required_fields(self):
        """测试所有规则包含必要字段"""
        for rule in ALL_RULES:
            assert rule.rule_id, "规则缺少 rule_id"
            assert rule.title, f"规则 {rule.rule_id} 缺少 title"
            assert rule.description, f"规则 {rule.rule_id} 缺少 description"
            assert rule.severity, f"规则 {rule.rule_id} 缺少 severity"
            assert rule.category, f"规则 {rule.rule_id} 缺少 category"
            assert rule.pattern, f"规则 {rule.rule_id} 缺少 pattern"
            assert rule.file_extensions, f"规则 {rule.rule_id} 缺少 file_extensions"
            assert rule.fix_suggestion, f"规则 {rule.rule_id} 缺少 fix_suggestion"

    def test_python_rules_target_python_files(self):
        """测试 Python 规则仅针对 .py 文件"""
        for rule in PYTHON_RULES:
            assert ".py" in rule.file_extensions, (
                f"Python 规则 {rule.rule_id} 未包含 .py 扩展名"
            )

    def test_javascript_rules_target_js_files(self):
        """测试 JavaScript 规则针对 .js 文件"""
        for rule in JAVASCRIPT_RULES:
            assert any(
                ext in rule.file_extensions
                for ext in [".js", ".jsx", ".ts", ".tsx"]
            ), f"JS 规则 {rule.rule_id} 未包含 JS 扩展名"

    def test_rule_patterns_are_valid_regex(self):
        """测试规则模式是有效的正则表达式"""
        for rule in ALL_RULES:
            assert isinstance(rule.pattern, re.Pattern), (
                f"规则 {rule.rule_id} 的 pattern 不是有效的正则"
            )

    def test_rule_id_naming_convention(self):
        """测试规则 ID 命名规范"""
        for rule in PYTHON_RULES:
            assert rule.rule_id.startswith("VL-P"), (
                f"Python 规则 {rule.rule_id} 不符合 VL-P 命名规范"
            )
        for rule in JAVASCRIPT_RULES:
            assert rule.rule_id.startswith("VL-J"), (
                f"JS 规则 {rule.rule_id} 不符合 VL-J 命名规范"
            )


class TestRuleMatching:
    """规则匹配逻辑测试"""

    def test_get_rules_for_python_file(self):
        """测试获取 Python 文件的适用规则"""
        rules = get_rules_for_file(".py")
        assert len(rules) > 0
        assert all(".py" in r.file_extensions for r in rules)

    def test_get_rules_for_javascript_file(self):
        """测试获取 JavaScript 文件的适用规则"""
        rules = get_rules_for_file(".js")
        assert len(rules) > 0

    def test_get_rules_for_unknown_extension(self):
        """测试未知扩展名返回空规则列表"""
        rules = get_rules_for_file(".xyz")
        assert len(rules) == 0

    def test_get_rule_by_id(self):
        """测试通过 ID 查找规则"""
        rule = get_rule_by_id("VL-P001")
        assert rule is not None
        assert rule.rule_id == "VL-P001"
        assert "SQL" in rule.title

    def test_get_rule_by_nonexistent_id(self):
        """测试查找不存在的规则 ID"""
        rule = get_rule_by_id("VL-Z999")
        assert rule is None

    def test_sql_injection_pattern_match(self):
        """测试 SQL 注入规则模式匹配"""
        rule = get_rule_by_id("VL-P001")
        assert rule is not None

        # 应匹配的代码
        assert rule.pattern.search('cursor.execute(f"SELECT * FROM {table}")')
        assert rule.pattern.search('cursor.execute("SELECT * FROM users WHERE id = %s" % uid)')

    def test_command_injection_pattern_match(self):
        """测试命令注入规则模式匹配"""
        rule = get_rule_by_id("VL-P002")
        assert rule is not None

        # 应匹配
        assert rule.pattern.search("os.system('ls -la')")
        assert rule.pattern.search("subprocess.call(cmd, shell=True)")

    def test_hardcoded_secret_pattern_match(self):
        """测试硬编码密钥规则模式匹配"""
        rule = get_rule_by_id("VL-P005")
        assert rule is not None

        # 应匹配
        assert rule.pattern.search('password = "mysecretpassword"')
        assert rule.pattern.search('api_key = "sk-1234567890"')

        # 排除模式应生效
        assert rule.exclude_pattern is not None
        assert rule.exclude_pattern.search("os.environ.get('API_KEY')")

    def test_eval_pattern_match(self):
        """测试 eval 规则模式匹配"""
        rule = get_rule_by_id("VL-J002")
        assert rule is not None

        # 应匹配
        assert rule.pattern.search("eval(userInput)")
        assert rule.pattern.search("new Function('return ' + code)")
