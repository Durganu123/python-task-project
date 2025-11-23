"""
ReportGenerator - Generate HTML and terminal reports for XSS scan results.

This module formats scan results into readable reports for analysis.
"""

from dataclasses import dataclass
from typing import List, Dict, Any, Optional
from datetime import datetime
import html
import json

from .scanner import ScanResult, ScanConfig
from .payload_generator import InjectionContext


class TerminalColors:
    """ANSI color codes for terminal output."""
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'

    @classmethod
    def disable(cls):
        """Disable colors (for non-TTY output)."""
        cls.HEADER = ''
        cls.BLUE = ''
        cls.CYAN = ''
        cls.GREEN = ''
        cls.YELLOW = ''
        cls.RED = ''
        cls.BOLD = ''
        cls.UNDERLINE = ''
        cls.END = ''


class ReportGenerator:
    """
    Generates reports from XSS scan results.

    Supports both terminal (colored text) and HTML output formats.
    """

    def __init__(
        self,
        results: List[ScanResult],
        config: ScanConfig,
        statistics: Dict[str, Any]
    ):
        """
        Initialize the report generator.

        Args:
            results: List of ScanResult objects
            config: The ScanConfig used for scanning
            statistics: Dictionary of scan statistics
        """
        self.results = results
        self.config = config
        self.statistics = statistics
        self.timestamp = datetime.now()

    def generate_terminal_report(self, use_colors: bool = True) -> str:
        """
        Generate a terminal-friendly report.

        Args:
            use_colors: Whether to use ANSI color codes

        Returns:
            Formatted string for terminal output
        """
        if not use_colors:
            TerminalColors.disable()

        c = TerminalColors
        lines = []

        # Header
        lines.append("")
        lines.append(f"{c.BOLD}{c.HEADER}{'='*60}{c.END}")
        lines.append(f"{c.BOLD}{c.HEADER}         REFLECTED XSS SCANNER REPORT{c.END}")
        lines.append(f"{c.BOLD}{c.HEADER}{'='*60}{c.END}")
        lines.append("")

        # Scan information
        lines.append(f"{c.BOLD}Scan Information:{c.END}")
        lines.append(f"  Target URL: {c.CYAN}{self.config.url}{c.END}")
        lines.append(f"  Method: {self.config.method}")
        lines.append(f"  Parameters: {', '.join(self.config.parameters)}")
        lines.append(f"  Timestamp: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")

        # Statistics
        lines.append(f"{c.BOLD}Statistics:{c.END}")
        lines.append(f"  Total Requests: {self.statistics['total_requests']}")
        lines.append(f"  Reflections Found: {c.YELLOW}{self.statistics['total_reflected']}{c.END}")
        lines.append(f"  Parameters Scanned: {self.statistics['parameters_scanned']}")

        vuln_count = self.statistics['parameters_vulnerable']
        if vuln_count > 0:
            lines.append(f"  Vulnerable Parameters: {c.RED}{vuln_count}{c.END}")
        else:
            lines.append(f"  Vulnerable Parameters: {c.GREEN}0{c.END}")

        if self.statistics['errors'] > 0:
            lines.append(f"  Errors: {c.YELLOW}{self.statistics['errors']}{c.END}")
        lines.append("")

        # Reflected payloads
        reflected = [r for r in self.results if r.reflected]

        if reflected:
            lines.append(f"{c.BOLD}{c.RED}REFLECTED PAYLOADS FOUND:{c.END}")
            lines.append(f"{'-'*60}")

            # Group by parameter
            by_param: Dict[str, List[ScanResult]] = {}
            for result in reflected:
                if result.parameter not in by_param:
                    by_param[result.parameter] = []
                by_param[result.parameter].append(result)

            for param, param_results in by_param.items():
                lines.append("")
                lines.append(f"{c.BOLD}Parameter: {c.CYAN}{param}{c.END}")

                for result in param_results:
                    # Truncate long payloads for display
                    payload_display = result.payload.value
                    if len(payload_display) > 60:
                        payload_display = payload_display[:57] + "..."

                    lines.append(f"  {c.YELLOW}→{c.END} Payload: {payload_display}")
                    lines.append(f"    Context: {result.payload.context.name}")
                    lines.append(f"    Description: {result.payload.description}")
                    lines.append(f"    Reflection Count: {result.reflection_count}")
                    lines.append(f"    Response Code: {result.response_code}")

                    if result.payload.bypass_technique:
                        lines.append(f"    Bypass: {result.payload.bypass_technique}")

                    if result.contexts_found:
                        ctx_names = [ctx.context.name for ctx in result.contexts_found]
                        lines.append(f"    Detected Contexts: {', '.join(ctx_names)}")

                    lines.append("")

        else:
            lines.append(f"{c.GREEN}No reflected payloads found.{c.END}")
            lines.append("")

        # Errors summary
        errors = [r for r in self.results if r.error]
        if errors:
            lines.append(f"{c.BOLD}Errors ({len(errors)}):{c.END}")
            for result in errors[:5]:  # Show first 5 errors
                lines.append(f"  - {result.parameter}: {result.error}")
            if len(errors) > 5:
                lines.append(f"  ... and {len(errors) - 5} more errors")
            lines.append("")

        # Footer
        lines.append(f"{c.BOLD}{'='*60}{c.END}")
        lines.append(f"Scan completed at {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")

        return '\n'.join(lines)

    def generate_html_report(self) -> str:
        """
        Generate an HTML report.

        Returns:
            HTML string
        """
        reflected = [r for r in self.results if r.reflected]

        # Group reflected results by parameter
        by_param: Dict[str, List[ScanResult]] = {}
        for result in reflected:
            if result.parameter not in by_param:
                by_param[result.parameter] = []
            by_param[result.parameter].append(result)

        # Build HTML
        html_content = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>XSS Scanner Report - {html.escape(self.config.url)}</title>
    <style>
        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
            padding: 20px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 20px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        .header h1 {{
            font-size: 2em;
            margin-bottom: 10px;
        }}
        .header .url {{
            font-family: monospace;
            background: rgba(255,255,255,0.2);
            padding: 5px 10px;
            border-radius: 5px;
            word-break: break-all;
        }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }}
        .stat-card {{
            background: white;
            padding: 20px;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            text-align: center;
        }}
        .stat-card .number {{
            font-size: 2.5em;
            font-weight: bold;
            color: #667eea;
        }}
        .stat-card.danger .number {{
            color: #e74c3c;
        }}
        .stat-card.success .number {{
            color: #27ae60;
        }}
        .stat-card .label {{
            color: #666;
            font-size: 0.9em;
        }}
        .section {{
            background: white;
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .section h2 {{
            color: #333;
            border-bottom: 2px solid #667eea;
            padding-bottom: 10px;
            margin-bottom: 20px;
        }}
        .parameter-group {{
            margin-bottom: 25px;
        }}
        .parameter-name {{
            background: #667eea;
            color: white;
            padding: 10px 15px;
            border-radius: 5px;
            font-family: monospace;
            font-size: 1.1em;
            margin-bottom: 15px;
        }}
        .payload-item {{
            background: #f8f9fa;
            border-left: 4px solid #e74c3c;
            padding: 15px;
            margin-bottom: 10px;
            border-radius: 0 5px 5px 0;
        }}
        .payload-value {{
            font-family: monospace;
            background: #2d2d2d;
            color: #f8f8f2;
            padding: 10px;
            border-radius: 5px;
            overflow-x: auto;
            white-space: pre-wrap;
            word-break: break-all;
            margin-bottom: 10px;
        }}
        .payload-meta {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 10px;
            font-size: 0.9em;
        }}
        .payload-meta span {{
            background: #e9ecef;
            padding: 5px 10px;
            border-radius: 3px;
        }}
        .payload-meta .context {{
            background: #ffeeba;
        }}
        .payload-meta .bypass {{
            background: #d4edda;
        }}
        .no-results {{
            text-align: center;
            padding: 40px;
            color: #27ae60;
        }}
        .no-results .icon {{
            font-size: 4em;
            margin-bottom: 10px;
        }}
        .info-table {{
            width: 100%;
            border-collapse: collapse;
        }}
        .info-table td {{
            padding: 10px;
            border-bottom: 1px solid #eee;
        }}
        .info-table td:first-child {{
            font-weight: bold;
            width: 200px;
            color: #666;
        }}
        .footer {{
            text-align: center;
            color: #666;
            padding: 20px;
            font-size: 0.9em;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 XSS Scanner Report</h1>
            <p class="url">{html.escape(self.config.url)}</p>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="number">{self.statistics['total_requests']}</div>
                <div class="label">Total Requests</div>
            </div>
            <div class="stat-card {'danger' if self.statistics['total_reflected'] > 0 else 'success'}">
                <div class="number">{self.statistics['total_reflected']}</div>
                <div class="label">Reflections Found</div>
            </div>
            <div class="stat-card">
                <div class="number">{self.statistics['parameters_scanned']}</div>
                <div class="label">Parameters Scanned</div>
            </div>
            <div class="stat-card {'danger' if self.statistics['parameters_vulnerable'] > 0 else 'success'}">
                <div class="number">{self.statistics['parameters_vulnerable']}</div>
                <div class="label">Vulnerable Parameters</div>
            </div>
        </div>

        <div class="section">
            <h2>Scan Configuration</h2>
            <table class="info-table">
                <tr>
                    <td>Method</td>
                    <td>{self.config.method}</td>
                </tr>
                <tr>
                    <td>Parameters</td>
                    <td>{', '.join(self.config.parameters)}</td>
                </tr>
                <tr>
                    <td>Auto-Detect Context</td>
                    <td>{'Yes' if self.config.auto_detect_context else 'No'}</td>
                </tr>
                <tr>
                    <td>Bypass Techniques</td>
                    <td>{'Enabled' if self.config.include_bypass_payloads else 'Disabled'}</td>
                </tr>
                <tr>
                    <td>Scan Time</td>
                    <td>{self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</td>
                </tr>
            </table>
        </div>

        <div class="section">
            <h2>Findings</h2>
            {self._generate_findings_html(by_param)}
        </div>

        <div class="footer">
            Generated by Reflected XSS Scanner | {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}
        </div>
    </div>
</body>
</html>'''

        return html_content

    def _generate_findings_html(self, by_param: Dict[str, List[ScanResult]]) -> str:
        """Generate the findings section HTML."""
        if not by_param:
            return '''
            <div class="no-results">
                <div class="icon">✅</div>
                <h3>No Reflected Payloads Found</h3>
                <p>The scanner did not detect any reflected XSS vulnerabilities.</p>
            </div>
            '''

        findings_html = []

        for param, results in by_param.items():
            findings_html.append(f'''
            <div class="parameter-group">
                <div class="parameter-name">Parameter: {html.escape(param)}</div>
            ''')

            for result in results:
                bypass_badge = ''
                if result.payload.bypass_technique:
                    bypass_badge = f'<span class="bypass">Bypass: {html.escape(result.payload.bypass_technique)}</span>'

                ctx_names = ', '.join([ctx.context.name for ctx in result.contexts_found]) if result.contexts_found else 'N/A'

                findings_html.append(f'''
                <div class="payload-item">
                    <div class="payload-value">{html.escape(result.payload.value)}</div>
                    <div class="payload-meta">
                        <span class="context">Context: {html.escape(result.payload.context.name)}</span>
                        <span>Reflections: {result.reflection_count}</span>
                        <span>HTTP {result.response_code}</span>
                        <span>Detected: {html.escape(ctx_names)}</span>
                        {bypass_badge}
                    </div>
                    <p style="margin-top: 10px; color: #666;">
                        {html.escape(result.payload.description)}
                    </p>
                </div>
                ''')

            findings_html.append('</div>')

        return '\n'.join(findings_html)

    def generate_json_report(self) -> str:
        """Generate a JSON report for programmatic consumption."""
        report = {
            'scan_info': {
                'url': self.config.url,
                'method': self.config.method,
                'parameters': self.config.parameters,
                'timestamp': self.timestamp.isoformat(),
                'auto_detect_context': self.config.auto_detect_context,
            },
            'statistics': self.statistics,
            'findings': [],
        }

        for result in self.results:
            if result.reflected:
                report['findings'].append({
                    'parameter': result.parameter,
                    'payload': result.payload.value,
                    'payload_context': result.payload.context.name,
                    'description': result.payload.description,
                    'bypass_technique': result.payload.bypass_technique,
                    'reflection_count': result.reflection_count,
                    'response_code': result.response_code,
                    'detected_contexts': [
                        {
                            'context': ctx.context.name,
                            'confidence': ctx.confidence
                        }
                        for ctx in result.contexts_found
                    ]
                })

        return json.dumps(report, indent=2)

    def save_report(
        self,
        filepath: str,
        format: str = 'html'
    ) -> None:
        """
        Save the report to a file.

        Args:
            filepath: Path to save the report
            format: Report format ('html', 'terminal', 'json')
        """
        if format == 'html':
            content = self.generate_html_report()
        elif format == 'json':
            content = self.generate_json_report()
        else:
            content = self.generate_terminal_report(use_colors=False)

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
