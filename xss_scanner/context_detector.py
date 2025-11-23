"""
ContextDetector - Automatic injection context detection.

This module analyzes HTTP responses to determine where user input is reflected
and in what context (HTML tag, attribute, JavaScript, etc.).
"""

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple
from enum import Enum

from .payload_generator import InjectionContext


@dataclass
class ReflectionPoint:
    """Represents a point where input was reflected in the response."""
    position: int
    context: InjectionContext
    surrounding_code: str
    confidence: float  # 0.0 to 1.0

    def __repr__(self) -> str:
        return f"ReflectionPoint(context={self.context.name}, confidence={self.confidence:.2f})"


class ContextDetector:
    """
    Detects the injection context by analyzing response content.

    This class uses pattern matching and HTML parsing heuristics to determine
    where user input is reflected and what type of context surrounds it.

    Detection Strategy:
    ------------------
    1. Send probe value and find all reflection points
    2. For each reflection, analyze surrounding characters/patterns
    3. Determine context based on HTML/JS syntax patterns
    4. Return detected contexts with confidence scores
    """

    # Context detection patterns (regex patterns for surrounding content)
    PATTERNS = {
        # Inside HTML comment: <!-- ... PROBE ... -->
        InjectionContext.COMMENT: [
            (r'<!--[^>]*$', r'^[^>]*-->', 0.95),
        ],
        # Inside script tag content (JS context)
        InjectionContext.JS_STRING: [
            (r'<script[^>]*>[^<]*["\']', r'["\'][^<]*</script>', 0.90),
            (r'["\'][^"\']*$', r'^[^"\']*["\']', 0.70),
        ],
        # Inside attribute value with quotes
        InjectionContext.ATTRIBUTE_VALUE: [
            (r'<[^>]+\s\w+\s*=\s*"[^"]*$', r'^[^"]*"', 0.90),
            (r"<[^>]+\s\w+\s*=\s*'[^']*$", r"^[^']*'", 0.90),
            (r'\s\w+\s*=\s*"[^"]*$', r'^[^"]*"', 0.85),
            (r"\s\w+\s*=\s*'[^']*$", r"^[^']*'", 0.85),
        ],
        # As attribute name (after tag name, before =)
        InjectionContext.ATTRIBUTE_NAME: [
            (r'<\w+\s+$', r'^\s*=', 0.90),
            (r'<\w+\s+[\w\-]+\s+$', r'^\s*=', 0.85),
            (r'\s$', r'^[^=]*=\s*["\']', 0.70),
        ],
        # Inside tag name: <PROBE
        InjectionContext.TAG_NAME: [
            (r'<$', r'^[^>]*>', 0.90),
            (r'</$', r'^[^>]*>', 0.85),
        ],
        # Inside URL parameter
        InjectionContext.URL_PARAMETER: [
            (r'(?:href|src|action)\s*=\s*["\'][^"\']*\?[^"\']*$', r'^[^"\']*["\']', 0.85),
            (r'(?:href|src|action)\s*=\s*["\'][^"\']*&[^"\']*$', r'^[^"\']*["\']', 0.80),
        ],
        # Inside template literal
        InjectionContext.JS_TEMPLATE: [
            (r'`[^`]*\$\{[^}]*$', r'^[^}]*\}[^`]*`', 0.90),
            (r'`[^`]*$', r'^[^`]*`', 0.75),
        ],
    }

    def __init__(self, context_window: int = 200):
        """
        Initialize the ContextDetector.

        Args:
            context_window: Number of characters to analyze around reflection point
        """
        self.context_window = context_window

    def detect_context(
        self,
        response_body: str,
        probe_value: str
    ) -> List[ReflectionPoint]:
        """
        Detect all contexts where the probe value is reflected.

        Args:
            response_body: The HTTP response body
            probe_value: The probe value to search for

        Returns:
            List of ReflectionPoint objects describing detected contexts
        """
        reflection_points = []

        # Find all occurrences of the probe value
        positions = self._find_all_positions(response_body, probe_value)

        for pos in positions:
            context, confidence, surrounding = self._analyze_position(
                response_body, pos, len(probe_value)
            )
            reflection_points.append(ReflectionPoint(
                position=pos,
                context=context,
                surrounding_code=surrounding,
                confidence=confidence
            ))

        return reflection_points

    def _find_all_positions(self, text: str, substring: str) -> List[int]:
        """Find all positions where substring occurs in text."""
        positions = []
        start = 0
        while True:
            pos = text.find(substring, start)
            if pos == -1:
                break
            positions.append(pos)
            start = pos + 1
        return positions

    def _analyze_position(
        self,
        response_body: str,
        position: int,
        probe_length: int
    ) -> Tuple[InjectionContext, float, str]:
        """
        Analyze the context at a specific position.

        Returns:
            Tuple of (context, confidence, surrounding_code)
        """
        # Extract surrounding context
        start = max(0, position - self.context_window)
        end = min(len(response_body), position + probe_length + self.context_window)

        before = response_body[start:position]
        after = response_body[position + probe_length:end]
        surrounding = response_body[start:end]

        # Check each context pattern
        best_context = InjectionContext.UNKNOWN
        best_confidence = 0.0

        for context, patterns in self.PATTERNS.items():
            for before_pattern, after_pattern, confidence in patterns:
                if (re.search(before_pattern, before) and
                    re.search(after_pattern, after)):
                    if confidence > best_confidence:
                        best_confidence = confidence
                        best_context = context

        # If no pattern matched, try heuristic detection
        if best_context == InjectionContext.UNKNOWN:
            best_context, best_confidence = self._heuristic_detection(
                before, after, response_body, position
            )

        return best_context, best_confidence, surrounding

    def _heuristic_detection(
        self,
        before: str,
        after: str,
        full_body: str,
        position: int
    ) -> Tuple[InjectionContext, float]:
        """
        Use heuristics when pattern matching fails.

        Analyzes the broader context to make educated guesses.
        """
        # Check if we're inside a script tag
        script_start = full_body.rfind('<script', 0, position)
        script_end = full_body.rfind('</script>', 0, position)

        if script_start > script_end:
            # We're inside a script tag
            # Check for string context
            quote_char = None
            for char in reversed(before[-50:]):
                if char in ('"', "'", '`'):
                    quote_char = char
                    break

            if quote_char == '`':
                return InjectionContext.JS_TEMPLATE, 0.60
            elif quote_char in ('"', "'"):
                return InjectionContext.JS_STRING, 0.60
            else:
                return InjectionContext.JS_CODE, 0.50

        # Check if we're inside a tag definition
        tag_open = before.rfind('<')
        tag_close = before.rfind('>')

        if tag_open > tag_close:
            # We're inside a tag
            equals_pos = before.rfind('=', tag_open)
            quote_after_equals = before.rfind('"', equals_pos) if equals_pos > -1 else -1

            if quote_after_equals > equals_pos:
                return InjectionContext.ATTRIBUTE_VALUE, 0.55
            elif '=' in after[:20]:
                return InjectionContext.ATTRIBUTE_NAME, 0.50
            else:
                return InjectionContext.TEXT_NODE, 0.40

        # Default to text node (most common case)
        return InjectionContext.TEXT_NODE, 0.40

    def detect_encoding_behavior(
        self,
        response_body: str,
        probe_payloads: List[str]
    ) -> dict:
        """
        Detect how the application encodes/filters special characters.

        Args:
            response_body: The HTTP response body
            probe_payloads: List of probe values with special chars

        Returns:
            Dictionary describing encoding behavior
        """
        encoding_info = {
            'double_quote_encoded': False,
            'single_quote_encoded': False,
            'less_than_encoded': False,
            'greater_than_encoded': False,
            'ampersand_encoded': False,
            'backtick_encoded': False,
        }

        encoding_checks = [
            ('PROBE_DQ"PROBE_DQ', '"', '&quot;', 'double_quote_encoded'),
            ("PROBE_SQ'PROBE_SQ", "'", '&#39;', 'single_quote_encoded'),
            ('PROBE_LT<PROBE_LT', '<', '&lt;', 'less_than_encoded'),
            ('PROBE_GT>PROBE_GT', '>', '&gt;', 'greater_than_encoded'),
            ('PROBE_AMP&PROBE_AMP', '&', '&amp;', 'ampersand_encoded'),
            ('PROBE_TICK`PROBE_TICK', '`', '&#96;', 'backtick_encoded'),
        ]

        for probe, raw_char, encoded_char, key in encoding_checks:
            # Check if the probe with raw char is in response
            if probe in response_body:
                encoding_info[key] = False
            # Check for common HTML entity encoding
            elif probe.replace(raw_char, encoded_char) in response_body:
                encoding_info[key] = True
            # Check for other encoding variations
            elif probe.replace(raw_char, '') in response_body:
                encoding_info[key] = True  # Character was stripped

        return encoding_info

    def suggest_payloads(
        self,
        reflection_points: List[ReflectionPoint],
        encoding_info: dict
    ) -> List[InjectionContext]:
        """
        Suggest which payload contexts to prioritize based on detection.

        Args:
            reflection_points: Detected reflection points
            encoding_info: Encoding behavior information

        Returns:
            List of contexts to test, ordered by likelihood of success
        """
        contexts = []

        for point in reflection_points:
            if point.confidence >= 0.5:
                contexts.append(point.context)

        # If angle brackets aren't encoded, add text node context
        if not encoding_info.get('less_than_encoded', True):
            if InjectionContext.TEXT_NODE not in contexts:
                contexts.append(InjectionContext.TEXT_NODE)

        # If quotes aren't encoded, attribute contexts are viable
        if not encoding_info.get('double_quote_encoded', True):
            if InjectionContext.ATTRIBUTE_VALUE not in contexts:
                contexts.append(InjectionContext.ATTRIBUTE_VALUE)

        # Always include UNKNOWN as fallback for generic payloads
        if InjectionContext.UNKNOWN not in contexts:
            contexts.append(InjectionContext.UNKNOWN)

        return contexts
