"""
示例：SQL 注入漏洞代码

⚠️ 警告：此代码仅用于安全审计演示，切勿在生产环境中使用！
"""

import sqlite3


def get_user_vulnerable(user_id: str) -> dict:
    """❌ 不安全：使用字符串拼接构建 SQL 查询

    攻击者可以输入 "1 OR 1=1" 来获取所有用户数据，
    或使用 UNION SELECT 读取其他表的数据。
    """
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    # 危险：直接拼接用户输入到 SQL 语句
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    result = cursor.fetchone()
    conn.close()
    return result


def search_users_vulnerable(keyword: str) -> list:
    """❌ 不安全：使用 %s 格式化构建 SQL 查询"""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE name LIKE '%s'" % keyword
    cursor.execute(query)
    results = cursor.fetchall()
    conn.close()
    return results


def get_user_safe(user_id: int) -> dict:
    """✅ 安全：使用参数化查询

    参数化查询会自动处理转义，有效防止 SQL 注入。
    """
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    # 安全：使用参数占位符
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    result = cursor.fetchone()
    conn.close()
    return result
