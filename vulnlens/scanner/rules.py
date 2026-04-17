"""
VulnLens 内置安全规则定义

定义静态分析所使用的安全检测规则，包括规则 ID、描述、
匹配模式和严重等级。规则覆盖 SQL 注入、命令注入、
硬编码密钥、弱加密等常见安全漏洞类型。
"""

import re
from dataclasses import dataclass
from typing import Optional

from vulnlens.models.vulnerability import (
    Severity,
    VulnerabilityCategory,
)


@dataclass
class SecurityRule:
    """安全检测规则

    每条规则定义了一种特定的漏洞检测逻辑，包括模式匹配、
    严重等级和修复建议。
    """
    rule_id: str                                  # 规则唯一标识（如 VL-P001）
    title: str                                    # 规则标题
    description: str                              # 详细描述
    severity: Severity                            # 默认严重等级
    category: VulnerabilityCategory               # 漏洞类别
    pattern: re.Pattern                           # 正则匹配模式
    file_extensions: list[str]                    # 适用的文件扩展名
    fix_suggestion: str                           # 修复建议
    references: list[str]                         # 参考链接
    # 某些模式需要排除误报（如注释中的匹配）
    exclude_pattern: Optional[re.Pattern] = None

    def matches_extension(self, ext: str) -> bool:
        """检查文件扩展名是否匹配该规则"""
        return ext.lower() in self.file_extensions


# ============================================================
# Python 安全规则
# ============================================================

PYTHON_RULES: list[SecurityRule] = [
    SecurityRule(
        rule_id="VL-P001",
        title="SQL 注入风险",
        description=(
            "检测到使用字符串拼接或 f-string 构建 SQL 查询，"
            "这可能导致 SQL 注入攻击。攻击者可通过构造恶意输入"
            "来执行任意 SQL 命令。"
        ),
        severity=Severity.CRITICAL,
        category=VulnerabilityCategory.INJECTION,
        pattern=re.compile(
            r'(?:execute|cursor\.execute)\s*\(\s*(?:f["\']|["\'][^"\']*%s|'
            r'\+\s*(?:str\()?|\.format\s*\()|'
            r'f["\'][^"\']*(?:SELECT|INSERT|UPDATE|DELETE|DROP)[^"\']*["\']|'
            r'["\'][^"\']*(?:SELECT|INSERT|UPDATE|DELETE|DROP)[^"\']*?%s|'
            r'"[^"]*SELECT[^"]*"\s*%|'
            r"'[^']*SELECT[^']*'\s*%",
            re.IGNORECASE,
        ),
        file_extensions=[".py"],
        fix_suggestion="使用参数化查询（placeholder）替代字符串拼接：cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
        references=[
            "https://owasp.org/www-community/attacks/SQL_Injection",
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        ],
    ),
    SecurityRule(
        rule_id="VL-P002",
        title="OS 命令注入风险",
        description=(
            "检测到使用 os.system / os.popen / subprocess.call 等函数"
            "执行外部命令，且可能包含用户可控输入，存在命令注入风险。"
        ),
        severity=Severity.CRITICAL,
        category=VulnerabilityCategory.INJECTION,
        pattern=re.compile(
            r'os\.(?:system|popen|spawn(?:l?pe?)?)\s*\(|'
            r'subprocess\.(?:call|run|Popen|check_output)\s*\('
            r'(?!.*shell\s*=\s*False)',
            re.IGNORECASE,
        ),
        file_extensions=[".py"],
        fix_suggestion="使用 subprocess.run 且设置 shell=False，并通过列表传参：subprocess.run(['ls', user_input], shell=False)",
        references=[
            "https://owasp.org/www-community/attacks/Command_Injection",
        ],
    ),
    SecurityRule(
        rule_id="VL-P003",
        title="路径遍历风险",
        description=(
            "检测到直接使用用户输入构建文件路径，"
            "攻击者可利用 ../ 等路径遍历符访问非授权文件。"
        ),
        severity=Severity.HIGH,
        category=VulnerabilityCategory.INJECTION,
        pattern=re.compile(
            r'open\s*\(\s*(?:f["\']|.*\+\s*|.*\.format|.*%s)',
            re.IGNORECASE,
        ),
        file_extensions=[".py"],
        fix_suggestion="使用 os.path.realpath 验证路径前缀，并检查是否在允许的目录范围内",
        references=[
            "https://owasp.org/www-community/attacks/Path_Traversal",
        ],
    ),
    SecurityRule(
        rule_id="VL-P004",
        title="弱哈希算法使用",
        description=(
            "检测到使用 MD5/SHA1 等弱哈希算法，"
            "这些算法已被证明存在碰撞漏洞，不适合用于安全场景。"
        ),
        severity=Severity.MEDIUM,
        category=VulnerabilityCategory.CRYPTO,
        pattern=re.compile(
            r'hashlib\.(?:md5|sha1)\s*\(|'
            r'Cryptodome\.Hash\.(?:MD5|SHA1)',
            re.IGNORECASE,
        ),
        file_extensions=[".py"],
        fix_suggestion="使用 SHA-256 或更强的哈希算法：hashlib.sha256()",
        references=[
            "https://owasp.org/www-community/vulnerabilities/Use_of_a_Broken_or_Risky_Cryptographic_Algorithm",
        ],
    ),
    SecurityRule(
        rule_id="VL-P005",
        title="硬编码密钥或密码",
        description=(
            "检测到源代码中硬编码的密码、API Key 或密钥，"
            "这会使得密钥泄露到版本控制系统中。"
        ),
        severity=Severity.HIGH,
        category=VulnerabilityCategory.CRYPTO,
        pattern=re.compile(
            r'(?:password|passwd|pwd|secret|api_key|apikey|token|'
            r'access_key|private_key)\s*=\s*["\'][^"\']{4,}["\']',
            re.IGNORECASE,
        ),
        file_extensions=[".py"],
        exclude_pattern=re.compile(
            r'(?:password\s*=\s*["\'](?:xxx|changeme|your_password|placeholder|\*{4}|REDACTED)["\']'
            r'|os\.environ|getenv|os\.getenv)',
            re.IGNORECASE,
        ),
        fix_suggestion="使用环境变量或密钥管理服务存储敏感信息：os.environ.get('API_KEY')",
        references=[
            "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key",
        ],
    ),
    SecurityRule(
        rule_id="VL-P006",
        title="不安全的会话配置",
        description=(
            "检测到 Django/Flask 会话配置中使用了不安全的设置，"
            "如未设置 SESSION_COOKIE_SECURE 或使用签名会话而非加密会话。"
        ),
        severity=Severity.MEDIUM,
        category=VulnerabilityCategory.AUTH,
        pattern=re.compile(
            r'SESSION_COOKIE_SECURE\s*=\s*False|'
            r'SECRET_KEY\s*=\s*["\'][^"\']+["\']',
            re.IGNORECASE,
        ),
        file_extensions=[".py"],
        fix_suggestion="设置 SESSION_COOKIE_SECURE=True，SECRET_KEY 从环境变量加载",
        references=[
            "https://docs.djangoproject.com/en/stable/topics/http/sessions/",
        ],
    ),
    SecurityRule(
        rule_id="VL-P007",
        title="未经验证的用户输入",
        description=(
            "检测到直接使用 request.args/form/data 等用户输入"
            "而未进行验证或清洗。"
        ),
        severity=Severity.HIGH,
        category=VulnerabilityCategory.INPUT_VALIDATION,
        pattern=re.compile(
            r'request\.(?:args|form|data|json|values)\.get\s*\(',
            re.IGNORECASE,
        ),
        file_extensions=[".py"],
        fix_suggestion="使用输入验证库（如 marshmallow/pydantic）对所有用户输入进行校验和清洗",
        references=[
            "https://owasp.org/www-community/vulnerabilities/Input_Validation",
        ],
    ),
    SecurityRule(
        rule_id="VL-P008",
        title="调试模式开启",
        description=(
            "检测到 Flask/Django 调试模式在生产配置中被开启，"
            "这可能导致敏感信息泄露和远程代码执行。"
        ),
        severity=Severity.HIGH,
        category=VulnerabilityCategory.CONFIG,
        pattern=re.compile(
            r'(?:app\.)?debug\s*=\s*True|'
            r'DEBUG\s*=\s*True',
            re.IGNORECASE,
        ),
        file_extensions=[".py"],
        fix_suggestion="生产环境必须关闭调试模式：DEBUG=False",
        references=[
            "https://flask.palletsprojects.com/en/stable/debugging/",
        ],
    ),
    SecurityRule(
        rule_id="VL-P009",
        title="不安全的反序列化",
        description=(
            "检测到使用 pickle.loads/yaml.load 等不安全的反序列化方法，"
            "可能导致远程代码执行。"
        ),
        severity=Severity.CRITICAL,
        category=VulnerabilityCategory.DESERIALIZATION,
        pattern=re.compile(
            r'pickle\.loads?\s*\(|'
            r'yaml\.load\s*\((?!.*Loader)',
            re.IGNORECASE,
        ),
        file_extensions=[".py"],
        fix_suggestion="使用 json 替代 pickle，或使用 yaml.safe_load() 替代 yaml.load()",
        references=[
            "https://owasp.org/www-community/vulnerabilities/Insecure_Deserialization",
        ],
    ),
    SecurityRule(
        rule_id="VL-P010",
        title="不安全的临时文件创建",
        description=(
            "检测到使用 tempfile.mktemp 创建临时文件，"
            "该函数存在竞态条件漏洞（TOCTOU）。"
        ),
        severity=Severity.MEDIUM,
        category=VulnerabilityCategory.CONFIG,
        pattern=re.compile(
            r'tempfile\.mktemp\s*\(',
            re.IGNORECASE,
        ),
        file_extensions=[".py"],
        fix_suggestion="使用 tempfile.mkstemp() 或 tempfile.NamedTemporaryFile() 替代",
        references=[
            "https://docs.python.org/3/library/tempfile.html",
        ],
    ),
]

# ============================================================
# JavaScript 安全规则
# ============================================================

JAVASCRIPT_RULES: list[SecurityRule] = [
    SecurityRule(
        rule_id="VL-J001",
        title="DOM 型 XSS 风险",
        description=(
            "检测到将用户可控数据直接写入 DOM，"
            "可能导致跨站脚本攻击。"
        ),
        severity=Severity.HIGH,
        category=VulnerabilityCategory.XSS,
        pattern=re.compile(
            r'\.innerHTML\s*=|'
            r'document\.write\s*\(',
            re.IGNORECASE,
        ),
        file_extensions=[".js", ".jsx", ".ts", ".tsx"],
        fix_suggestion="使用 textContent 或安全的模板引擎替代 innerHTML",
        references=[
            "https://owasp.org/www-community/attacks/xss/",
        ],
    ),
    SecurityRule(
        rule_id="VL-J002",
        title="eval() 不安全使用",
        description=(
            "检测到使用 eval() / Function() / setTimeout(string) 等"
            "动态代码执行函数，可能导致代码注入。"
        ),
        severity=Severity.CRITICAL,
        category=VulnerabilityCategory.INJECTION,
        pattern=re.compile(
            r'\beval\s*\(|'
            r'new\s+Function\s*\(|'
            r'setTimeout\s*\(\s*["\']',
            re.IGNORECASE,
        ),
        file_extensions=[".js", ".jsx", ".ts", ".tsx"],
        fix_suggestion="避免使用 eval()，使用 JSON.parse() 解析 JSON 数据",
        references=[
            "https://owasp.org/www-community/attacks/Direct_Dynamic_Code_Evaluation_Eval_Injection",
        ],
    ),
    SecurityRule(
        rule_id="VL-J003",
        title="不安全的 CORS 配置",
        description=(
            "检测到 Access-Control-Allow-Origin 设置为 '*'，"
            "这允许任何源访问资源。"
        ),
        severity=Severity.MEDIUM,
        category=VulnerabilityCategory.CONFIG,
        pattern=re.compile(
            r'Access-Control-Allow-Origin["\s]*:?\s*["\']?\*["\']?|'
            r'cors\s*\(\s*\)|'
            r'origin\s*:\s*["\']\*["\']',
            re.IGNORECASE,
        ),
        file_extensions=[".js", ".jsx", ".ts", ".tsx"],
        fix_suggestion="仅允许可信域名：res.header('Access-Control-Allow-Origin', 'https://trusted.com')",
        references=[
            "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny",
        ],
    ),
    SecurityRule(
        rule_id="VL-J004",
        title="硬编码密钥或密码",
        description=(
            "检测到 JavaScript 代码中硬编码的密码、API Key 或密钥。"
        ),
        severity=Severity.HIGH,
        category=VulnerabilityCategory.CRYPTO,
        pattern=re.compile(
            r'(?:password|apiKey|api_key|secret|token|privateKey)\s*[:=]\s*["\'][^"\']{4,}["\']',
            re.IGNORECASE,
        ),
        file_extensions=[".js", ".jsx", ".ts", ".tsx"],
        exclude_pattern=re.compile(
            r'(?:process\.env|REDACTED|changeme|placeholder)',
            re.IGNORECASE,
        ),
        fix_suggestion="使用环境变量存储敏感信息：process.env.API_KEY",
        references=[
            "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key",
        ],
    ),
]

# 所有规则的汇总列表
ALL_RULES: list[SecurityRule] = PYTHON_RULES + JAVASCRIPT_RULES


def get_rules_for_file(file_extension: str) -> list[SecurityRule]:
    """获取适用于指定文件扩展名的所有规则

    Args:
        file_extension: 文件扩展名（如 '.py'、'.js'）

    Returns:
        匹配的规则列表
    """
    return [rule for rule in ALL_RULES if rule.matches_extension(file_extension)]


def get_rule_by_id(rule_id: str) -> Optional[SecurityRule]:
    """通过规则 ID 查找规则

    Args:
        rule_id: 规则 ID（如 'VL-P001'）

    Returns:
        匹配的规则，若未找到则返回 None
    """
    for rule in ALL_RULES:
        if rule.rule_id == rule_id:
            return rule
    return None
