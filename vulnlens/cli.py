"""
VulnLens 命令行界面

提供 scan 子命令，支持规则扫描和 LLM 审计两种模式，
输出终端报告、JSON 和 SARIF 格式的结果。
"""

import json
import os
import sys
import time
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

from vulnlens import __version__
from vulnlens.models.vulnerability import ScanResult, Severity
from vulnlens.scanner.engine import ScanEngine, SUPPORTED_EXTENSIONS
from vulnlens.llm.auditor import LLMAuditor
from vulnlens.utils.helpers import format_duration

console = Console()


@click.group()
@click.version_option(version=__version__, prog_name="VulnLens")
def cli() -> None:
    """🔍 VulnLens — 基于 LLM 的自动化源代码安全审计工具

    结合静态规则引擎与本地大语言模型，深度检测源代码安全漏洞。
    """
    pass


@cli.command()
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "--with-llm", is_flag=True, default=False,
    help="启用 LLM 深度审计（需本地运行 Ollama）",
)
@click.option(
    "--no-rule", is_flag=True, default=False,
    help="禁用规则引擎扫描",
)
@click.option(
    "--output", "-o", type=click.Path(),
    help="输出结果到文件（JSON 格式）",
)
@click.option(
    "--severity", "-s",
    type=click.Choice(["critical", "high", "medium", "low", "info"]),
    default="low",
    help="最低报告严重等级（默认: low）",
)
@click.option(
    "--model", type=str, default=None,
    help="指定 LLM 模型名称（如 qwen2.5-coder:7b）",
)
@click.option(
    "--base-url", type=str, default=None,
    help="Ollama API 地址",
)
def scan(
    target: str,
    with_llm: bool,
    no_rule: bool,
    output: str,
    severity: str,
    model: str,
    base_url: str,
) -> None:
    """扫描目标目录或文件中的安全漏洞

    TARGET: 要扫描的目录或文件路径
    """
    # 解析严重等级阈值
    severity_map = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
    }
    severity_threshold = severity_map[severity]

    # 打印扫描头部
    console.print()
    console.print(
        Panel.fit(
            "[bold cyan]🔍 VulnLens[/bold cyan] — 源代码安全审计\n"
            f"[dim]目标: {target}[/dim]",
            border_style="cyan",
        )
    )

    result = ScanResult(target_path=target)

    # ========== 阶段1：规则引擎扫描 ==========
    if not no_rule:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True,
        ) as progress:
            task = progress.add_task("🔍 规则引擎扫描中...", total=None)

            engine = ScanEngine(
                target_path=target,
                severity_threshold=severity_threshold,
            )
            rule_result = engine.scan()
            result.merge(rule_result)

        # 显示规则引擎结果
        console.print(
            f"  [green]✓[/green] 规则引擎扫描完成: "
            f"{rule_result.files_scanned} 个文件, "
            f"发现 {rule_result.total_count} 个问题, "
            f"耗时 {format_duration(rule_result.scan_duration)}"
        )

    # ========== 阶段2：LLM 深度审计 ==========
    if with_llm:
        auditor = LLMAuditor(base_url=base_url, model=model)

        # 检查 Ollama 可用性
        if not auditor.is_available():
            console.print(
                "  [yellow]⚠[/yellow] Ollama 服务不可用，跳过 LLM 审计。"
                "\n  请确保 Ollama 已安装并运行: https://ollama.ai"
            )
        else:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
                transient=True,
            ) as progress:
                task = progress.add_task("🧠 LLM 深度审计中...", total=None)

                # 扫描目标中的所有支持文件
                target_path = Path(target).resolve()
                llm_result = ScanResult(
                    target_path=str(target_path),
                    llm_enabled=True,
                )

                file_count = 0
                if target_path.is_file():
                    lang = SUPPORTED_EXTENSIONS.get(
                        target_path.suffix.lower(), "unknown"
                    )
                    if lang != "unknown":
                        file_result = auditor.audit_file(
                            str(target_path), language=lang
                        )
                        llm_result.merge(file_result)
                        file_count = 1
                else:
                    for root, dirs, files in os.walk(target_path):
                        dirs[:] = [
                            d for d in dirs
                            if d not in {
                                ".git", "__pycache__", "node_modules",
                                ".venv", "venv", ".tox",
                            }
                        ]
                        for filename in files:
                            file_path = Path(root) / filename
                            ext = file_path.suffix.lower()
                            lang = SUPPORTED_EXTENSIONS.get(ext)
                            if lang:
                                file_result = auditor.audit_file(
                                    str(file_path), language=lang
                                )
                                llm_result.merge(file_result)
                                file_count += 1

                llm_result.files_scanned = file_count
                result.merge(llm_result)
                result.llm_enabled = True

            console.print(
                f"  [green]✓[/green] LLM 审计完成: "
                f"{file_count} 个文件, "
                f"发现 {llm_result.total_count} 个问题, "
                f"耗时 {format_duration(llm_result.scan_duration)}"
            )

    # ========== 显示结果 ==========
    console.print()
    _print_results(result)

    # ========== 输出到文件 ==========
    if output:
        output_data = result.to_dict()
        output_path = Path(output)
        output_path.write_text(
            json.dumps(output_data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        console.print(f"\n  [green]✓[/green] 结果已保存到: {output}")

    # ========== 返回退出码 ==========
    if result.has_critical:
        sys.exit(2)  # 存在严重漏洞
    elif result.total_count > 0:
        sys.exit(1)  # 存在漏洞
    else:
        sys.exit(0)  # 无漏洞


def _print_results(result: ScanResult) -> None:
    """在终端打印格式化的扫描结果

    Args:
        result: 扫描结果
    """
    if result.total_count == 0:
        console.print(
            "  [bold green]✨ 未发现安全漏洞！[/bold green]"
        )
        return

    # 严重等级摘要
    summary_table = Table(title="📊 漏洞统计", show_header=False, border_style="dim")
    summary_table.add_column("等级", style="bold")
    summary_table.add_column("数量", justify="right")

    for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
        count = result.by_severity.get(severity, 0)
        if count > 0:
            summary_table.add_row(
                f"{severity.emoji} {severity.value.upper()}",
                str(count),
            )

    summary_table.add_row("[bold]总计[/bold]", f"[bold]{result.total_count}[/bold]")
    console.print(summary_table)
    console.print()

    # 漏洞详情列表
    vuln_table = Table(
        title="🔍 漏洞详情",
        show_lines=True,
        border_style="dim",
    )
    vuln_table.add_column("等级", width=8)
    vuln_table.add_column("规则 ID", width=12)
    vuln_table.add_column("标题", width=30)
    vuln_table.add_column("位置", width=35)
    vuln_table.add_column("来源", width=6)

    for vuln in result.vulnerabilities:
        vuln_table.add_row(
            f"{vuln.severity.emoji} {vuln.severity.value.upper()}",
            vuln.rule_id,
            vuln.title,
            str(vuln.location),
            vuln.source,
        )

    console.print(vuln_table)
    console.print()

    # 修复建议
    console.print("[bold]💡 修复建议:[/bold]")
    for i, vuln in enumerate(result.vulnerabilities[:10], 1):
        console.print(
            f"  {i}. [{vuln.severity.emoji}] {vuln.rule_id}: {vuln.title}"
        )
        if vuln.fix_suggestion:
            console.print(f"     [dim]→ {vuln.fix_suggestion}[/dim]")

    if result.total_count > 10:
        console.print(f"  ... 还有 {result.total_count - 10} 个漏洞，请查看完整报告")


@cli.command()
def rules() -> None:
    """列出所有内置安全规则"""
    from vulnlens.scanner.rules import ALL_RULES

    table = Table(title="📋 内置安全规则", show_lines=True, border_style="dim")
    table.add_column("规则 ID", width=12)
    table.add_column("标题", width=25)
    table.add_column("严重等级", width=10)
    table.add_column("类别", width=15)
    table.add_column("文件类型", width=15)

    for rule in ALL_RULES:
        table.add_row(
            rule.rule_id,
            rule.title,
            f"{rule.severity.emoji} {rule.severity.value}",
            rule.category.value,
            ", ".join(rule.file_extensions),
        )

    console.print(table)


@cli.command()
def check() -> None:
    """检查 LLM 服务可用性"""
    auditor = LLMAuditor()

    console.print("🔍 正在检查 LLM 服务...")
    console.print(f"  API 地址: {auditor.base_url}")
    console.print(f"  模型: {auditor.model}")

    if auditor.is_available():
        console.print("  [bold green]✓ LLM 服务可用[/bold green]")
    else:
        console.print("  [bold red]✗ LLM 服务不可用[/bold red]")
        console.print(
            "  请确保 Ollama 已安装并运行: https://ollama.ai"
        )


def main() -> None:
    """CLI 主入口"""
    cli()


if __name__ == "__main__":
    main()
