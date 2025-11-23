"""
CLI - Command-line interface for the XSS Scanner.

This module provides the main entry point and argument parsing.
"""

import argparse
import sys
import os
from typing import List, Optional
from urllib.parse import urlparse

from .payload_generator import InjectionContext
from .scanner import XSSScanner, ScanConfig
from .report_generator import ReportGenerator


def parse_contexts(context_str: str) -> List[InjectionContext]:
    """Parse comma-separated context names into InjectionContext enums."""
    contexts = []
    context_map = {ctx.name.lower(): ctx for ctx in InjectionContext}

    for name in context_str.split(','):
        name = name.strip().lower()
        if name in context_map:
            contexts.append(context_map[name])
        else:
            print(f"Warning: Unknown context '{name}', ignoring.")

    return contexts


def parse_headers(header_list: Optional[List[str]]) -> dict:
    """Parse header strings in 'Key: Value' format."""
    headers = {}
    if header_list:
        for h in header_list:
            if ':' in h:
                key, value = h.split(':', 1)
                headers[key.strip()] = value.strip()
    return headers


def parse_cookies(cookie_str: Optional[str]) -> dict:
    """Parse cookie string in 'key=value; key2=value2' format."""
    cookies = {}
    if cookie_str:
        for pair in cookie_str.split(';'):
            if '=' in pair:
                key, value = pair.split('=', 1)
                cookies[key.strip()] = value.strip()
    return cookies


def parse_data(data_list: Optional[List[str]]) -> dict:
    """Parse data strings in 'key=value' format."""
    data = {}
    if data_list:
        for d in data_list:
            if '=' in d:
                key, value = d.split('=', 1)
                data[key.strip()] = value.strip()
    return data


def validate_url(url: str) -> bool:
    """Validate that the URL is properly formed."""
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except Exception:
        return False


def progress_callback(current: int, total: int, message: str):
    """Display progress information."""
    if total > 0:
        percent = (current / total) * 100
        bar_length = 30
        filled = int(bar_length * current / total)
        bar = '█' * filled + '░' * (bar_length - filled)
        print(f"\r[{bar}] {percent:5.1f}% - {message}", end='', flush=True)
    else:
        print(f"\r{message}", end='', flush=True)


def main():
    """Main entry point for the CLI."""
    parser = argparse.ArgumentParser(
        description='Reflected XSS Scanner - Detect reflected XSS vulnerabilities',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Basic GET scan
  python -m xss_scanner -u "http://example.com/search" -p query,filter

  # POST request with form data
  python -m xss_scanner -u "http://example.com/login" -p username,password -m POST

  # Specify injection contexts
  python -m xss_scanner -u "http://example.com/page" -p input -c attribute_name,attribute_value

  # With custom headers and cookies
  python -m xss_scanner -u "http://example.com/api" -p q -H "Authorization: Bearer token" --cookie "session=abc123"

  # Generate HTML report
  python -m xss_scanner -u "http://example.com/search" -p query -o report.html --format html

  # Parallel scanning
  python -m xss_scanner -u "http://example.com/search" -p query --threads 10

Available contexts:
  text_node, attribute_value, attribute_name, tag_name, comment,
  js_string, js_template, js_code, url_parameter, unknown
        '''
    )

    # Required arguments
    parser.add_argument(
        '-u', '--url',
        required=True,
        help='Target URL to scan'
    )
    parser.add_argument(
        '-p', '--parameters',
        required=True,
        help='Comma-separated list of parameters to test'
    )

    # HTTP options
    parser.add_argument(
        '-m', '--method',
        choices=['GET', 'POST'],
        default='GET',
        help='HTTP method (default: GET)'
    )
    parser.add_argument(
        '-H', '--header',
        action='append',
        dest='headers',
        help='Custom header in "Key: Value" format (can be used multiple times)'
    )
    parser.add_argument(
        '--cookie',
        help='Cookie string in "key=value; key2=value2" format'
    )
    parser.add_argument(
        '-d', '--data',
        action='append',
        help='POST data in "key=value" format (can be used multiple times)'
    )
    parser.add_argument(
        '--json',
        action='store_true',
        help='Send POST data as JSON'
    )
    parser.add_argument(
        '--timeout',
        type=int,
        default=10,
        help='Request timeout in seconds (default: 10)'
    )
    parser.add_argument(
        '--no-redirect',
        action='store_true',
        help='Do not follow redirects'
    )
    parser.add_argument(
        '--insecure',
        action='store_true',
        help='Skip SSL certificate verification'
    )

    # Scanning options
    parser.add_argument(
        '-c', '--contexts',
        help='Comma-separated list of injection contexts to test'
    )
    parser.add_argument(
        '--no-auto-detect',
        action='store_true',
        help='Disable automatic context detection'
    )
    parser.add_argument(
        '--no-bypass',
        action='store_true',
        help='Disable filter bypass payloads'
    )
    parser.add_argument(
        '-t', '--threads',
        type=int,
        default=1,
        help='Number of concurrent threads (default: 1)'
    )
    parser.add_argument(
        '--async',
        action='store_true',
        dest='use_async',
        help='Use async I/O for scanning (requires aiohttp)'
    )

    # Output options
    parser.add_argument(
        '-o', '--output',
        help='Output file path for the report'
    )
    parser.add_argument(
        '-f', '--format',
        choices=['terminal', 'html', 'json'],
        default='terminal',
        help='Report format (default: terminal)'
    )
    parser.add_argument(
        '--no-color',
        action='store_true',
        help='Disable colored terminal output'
    )
    parser.add_argument(
        '-q', '--quiet',
        action='store_true',
        help='Suppress progress output'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )

    args = parser.parse_args()

    # Validate URL
    if not validate_url(args.url):
        print(f"Error: Invalid URL '{args.url}'")
        sys.exit(1)

    # Parse parameters
    parameters = [p.strip() for p in args.parameters.split(',') if p.strip()]
    if not parameters:
        print("Error: At least one parameter is required")
        sys.exit(1)

    # Parse optional arguments
    contexts = parse_contexts(args.contexts) if args.contexts else []
    headers = parse_headers(args.headers)
    cookies = parse_cookies(args.cookie)
    data = parse_data(args.data)

    # Create scan configuration
    config = ScanConfig(
        url=args.url,
        parameters=parameters,
        method=args.method,
        contexts=contexts,
        auto_detect_context=not args.no_auto_detect,
        headers=headers,
        cookies=cookies,
        data=data if data else None,
        json_body=args.json,
        timeout=args.timeout,
        threads=args.threads,
        use_async=args.use_async,
        verify_ssl=not args.insecure,
        follow_redirects=not args.no_redirect,
        include_bypass_payloads=not args.no_bypass,
    )

    # Print banner
    if not args.quiet:
        print_banner()
        print(f"\nTarget: {args.url}")
        print(f"Parameters: {', '.join(parameters)}")
        print(f"Method: {args.method}")
        if contexts:
            print(f"Contexts: {', '.join(c.name for c in contexts)}")
        print()

    # Create scanner and run
    scanner = XSSScanner(config)

    try:
        callback = None if args.quiet else progress_callback
        results = scanner.scan(progress_callback=callback)

        if not args.quiet:
            print("\n")  # New line after progress bar

        # Generate report
        statistics = scanner.get_statistics()
        report_gen = ReportGenerator(results, config, statistics)

        if args.output:
            report_gen.save_report(args.output, args.format)
            print(f"Report saved to: {args.output}")

        if args.format == 'terminal' or not args.output:
            print(report_gen.generate_terminal_report(use_colors=not args.no_color))
        elif args.format == 'json' and not args.output:
            print(report_gen.generate_json_report())

        # Exit with appropriate code
        if statistics['parameters_vulnerable'] > 0:
            sys.exit(2)  # Vulnerabilities found
        elif statistics['errors'] > 0:
            sys.exit(1)  # Errors occurred
        else:
            sys.exit(0)  # Clean run, no vulnerabilities

    except KeyboardInterrupt:
        print("\n\nScan interrupted by user.")
        sys.exit(130)
    except Exception as e:
        print(f"\nError: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)
    finally:
        scanner.close()


def print_banner():
    """Print the application banner."""
    banner = r"""
  ╔═══════════════════════════════════════════════════════════╗
  ║           REFLECTED XSS SCANNER v1.0                      ║
  ║     Context-Aware Payload Generation & Detection          ║
  ╚═══════════════════════════════════════════════════════════╝
    """
    print(banner)


if __name__ == '__main__':
    main()
