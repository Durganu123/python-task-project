"""
Tests for ContextDetector class.
"""

import pytest
from xss_scanner.context_detector import ContextDetector, ReflectionPoint
from xss_scanner.payload_generator import InjectionContext


class TestContextDetector:
    """Tests for the ContextDetector class."""

    def setup_method(self):
        """Set up test fixtures."""
        self.detector = ContextDetector()

    def test_detect_text_node_context(self):
        """Test detection of text node context."""
        html = '''<html><body><p>Hello PROBE_VALUE world</p></body></html>'''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 1
        # Should detect as text node or unknown
        assert points[0].context in (InjectionContext.TEXT_NODE, InjectionContext.UNKNOWN)

    def test_detect_attribute_value_double_quote(self):
        """Test detection of double-quoted attribute value."""
        html = '''<input type="text" value="PROBE_VALUE" name="test">'''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 1
        assert points[0].context == InjectionContext.ATTRIBUTE_VALUE
        assert points[0].confidence >= 0.8

    def test_detect_attribute_value_single_quote(self):
        """Test detection of single-quoted attribute value."""
        html = '''<input type='text' value='PROBE_VALUE' name='test'>'''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 1
        assert points[0].context == InjectionContext.ATTRIBUTE_VALUE

    def test_detect_attribute_name(self):
        """Test detection of attribute name context."""
        html = '''<div PROBE_VALUE="test">content</div>'''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 1
        # Should detect as attribute name
        assert points[0].context in (
            InjectionContext.ATTRIBUTE_NAME,
            InjectionContext.UNKNOWN
        )

    def test_detect_js_string_double_quote(self):
        """Test detection of JavaScript string with double quotes."""
        html = '''<script>var x = "PROBE_VALUE";</script>'''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 1
        assert points[0].context in (
            InjectionContext.JS_STRING,
            InjectionContext.ATTRIBUTE_VALUE,
            InjectionContext.UNKNOWN
        )

    def test_detect_comment_context(self):
        """Test detection of HTML comment context."""
        html = '''<html><!-- Debug: PROBE_VALUE --><body></body></html>'''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 1
        assert points[0].context == InjectionContext.COMMENT
        assert points[0].confidence >= 0.9

    def test_multiple_reflections(self):
        """Test detection of multiple reflection points."""
        html = '''
        <p>First: PROBE_VALUE</p>
        <input value="PROBE_VALUE">
        <p>Third: PROBE_VALUE</p>
        '''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 3

    def test_no_reflection(self):
        """Test when probe is not found."""
        html = '''<html><body><p>Hello world</p></body></html>'''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 0

    def test_reflection_point_has_position(self):
        """Test that reflection points include position."""
        html = '''prefix PROBE_VALUE suffix'''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 1
        assert points[0].position == 7  # Position in string

    def test_reflection_point_has_surrounding_code(self):
        """Test that reflection points include surrounding code."""
        html = '''<div>PROBE_VALUE</div>'''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 1
        assert 'PROBE_VALUE' in points[0].surrounding_code
        assert '<div>' in points[0].surrounding_code

    def test_confidence_scores(self):
        """Test that confidence scores are reasonable."""
        # High confidence case
        html = '''<input value="PROBE_VALUE">'''
        points = self.detector.detect_context(html, 'PROBE_VALUE')

        assert len(points) == 1
        assert 0.0 <= points[0].confidence <= 1.0

    def test_detect_encoding_behavior(self):
        """Test encoding behavior detection."""
        # Encoded response
        encoded_html = '''<p>PROBE_DQ&quot;PROBE_DQ</p>'''
        probes = ['PROBE_DQ"PROBE_DQ']

        encoding = self.detector.detect_encoding_behavior(encoded_html, probes)

        assert encoding['double_quote_encoded'] == True

    def test_detect_no_encoding(self):
        """Test detection when no encoding is applied."""
        raw_html = '''<p>PROBE_DQ"PROBE_DQ</p>'''
        probes = ['PROBE_DQ"PROBE_DQ']

        encoding = self.detector.detect_encoding_behavior(raw_html, probes)

        assert encoding['double_quote_encoded'] == False


class TestReflectionPoint:
    """Tests for ReflectionPoint dataclass."""

    def test_reflection_point_creation(self):
        """Test creating a ReflectionPoint."""
        point = ReflectionPoint(
            position=100,
            context=InjectionContext.TEXT_NODE,
            surrounding_code='<p>test</p>',
            confidence=0.85
        )

        assert point.position == 100
        assert point.context == InjectionContext.TEXT_NODE
        assert point.confidence == 0.85

    def test_reflection_point_repr(self):
        """Test string representation."""
        point = ReflectionPoint(
            position=0,
            context=InjectionContext.ATTRIBUTE_VALUE,
            surrounding_code='',
            confidence=0.9
        )

        repr_str = repr(point)
        assert 'ATTRIBUTE_VALUE' in repr_str
        assert '0.90' in repr_str
