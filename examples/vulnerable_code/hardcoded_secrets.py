"""
示例：硬编码密钥和密码漏洞代码

⚠️ 警告：此代码仅用于安全审计演示，切勿在生产环境中使用！
"""

import hashlib
import os


# ❌ 不安全：硬编码数据库密码
DB_PASSWORD = "SuperSecret123!"
API_KEY = "sk-abc123def456ghi789jkl012mno345pqr678"


# ❌ 不安全：硬编码 AWS 密钥
aws_access_key = "AKIAIOSFODNN7EXAMPLE"
aws_secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


# ❌ 不安全：硬编码 JWT Secret
SECRET_KEY = "my-super-secret-jwt-key-2024"


# ❌ 不安全：使用 MD5 哈希密码
def hash_password_vulnerable(password: str) -> str:
    """使用 MD5 哈希密码 — MD5 已被证明不安全"""
    return hashlib.md5(password.encode()).hexdigest()


# ✅ 安全：使用 SHA-256 加盐哈希
def hash_password_safe(password: str) -> str:
    """使用 SHA-256 加盐哈希密码"""
    salt = os.urandom(32)
    return hashlib.sha256(salt + password.encode()).hexdigest()


# ❌ 不安全：直接从环境变量读取但提供默认值
def get_database_url() -> str:
    """不安全：提供了默认的数据库连接字符串"""
    return os.environ.get("DATABASE_URL", "postgresql://admin:password@localhost/app")
