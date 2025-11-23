"""
Reflected XSS Scanner - A Python-based security testing tool.

This package provides context-aware XSS payload generation and reflection detection.
"""

__version__ = "1.0.0"
__author__ = "XSS Scanner"

from .payload_generator import PayloadGenerator, InjectionContext
from .context_detector import ContextDetector
from .scanner import XSSScanner
from .report_generator import ReportGenerator

__all__ = [
    "PayloadGenerator",
    "InjectionContext",
    "ContextDetector",
    "XSSScanner",
    "ReportGenerator",
]
