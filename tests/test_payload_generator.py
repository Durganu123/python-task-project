"""
Tests for PayloadGenerator class.
"""

import pytest
from xss_scanner.payload_generator import PayloadGenerator, InjectionContext, Payload


class TestPayloadGenerator:
    """Tests for the PayloadGenerator class."""

    def setup_method(self):
        """Set up test fixtures."""
        self.generator = PayloadGenerator(include_bypass_techniques=True)

    def test_text_node_payloads(self):
        """Test that TEXT_NODE payloads contain script/event handler tags."""
        payloads = self.generator.get_payloads(InjectionContext.TEXT_NODE)

        assert len(payloads) > 0
        assert all(isinstance(p, Payload) for p in payloads)
        assert all(p.context == InjectionContext.TEXT_NODE for p in payloads)

        # Should contain complete HTML tags
        values = [p.value for p in payloads]
        assert any('<script>' in v for v in values)
        assert any('<img' in v and 'onerror' in v for v in values)
        assert any('<svg' in v and 'onload' in v for v in values)

    def test_attribute_value_payloads(self):
        """Test that ATTRIBUTE_VALUE payloads break out of quotes."""
        payloads = self.generator.get_payloads(InjectionContext.ATTRIBUTE_VALUE)

        assert len(payloads) > 0

        values = [p.value for p in payloads]
        # Should contain quote breakouts
        assert any(v.startswith('"') or v.startswith("'") for v in values)
        # Should inject event handlers
        assert any('onmouseover' in v or 'onclick' in v or 'onfocus' in v for v in values)

    def test_attribute_name_payloads(self):
        """Test that ATTRIBUTE_NAME payloads inject event handlers."""
        payloads = self.generator.get_payloads(InjectionContext.ATTRIBUTE_NAME)

        assert len(payloads) > 0
        assert all(p.context == InjectionContext.ATTRIBUTE_NAME for p in payloads)

        values = [p.value for p in payloads]
        # Should contain direct event handlers
        assert any(v.startswith('on') for v in values)
        assert any('onmouseover' in v for v in values)
        assert any('onclick' in v for v in values)
        assert any('onfocus' in v for v in values)

    def test_js_string_payloads(self):
        """Test that JS_STRING payloads break out of string context."""
        payloads = self.generator.get_payloads(InjectionContext.JS_STRING)

        assert len(payloads) > 0

        values = [p.value for p in payloads]
        # Should contain string terminators
        assert any('";' in v or "';" in v for v in values)
        assert any('alert' in v for v in values)

    def test_comment_payloads(self):
        """Test that COMMENT payloads break out of comment context."""
        payloads = self.generator.get_payloads(InjectionContext.COMMENT)

        assert len(payloads) > 0

        values = [p.value for p in payloads]
        # Should contain comment terminators
        assert any('-->' in v for v in values)

    def test_all_payloads(self):
        """Test that get_all_payloads returns payloads for all contexts."""
        all_payloads = self.generator.get_all_payloads()

        contexts_covered = set(p.context for p in all_payloads)

        assert len(all_payloads) > 0
        # Should cover multiple contexts
        assert len(contexts_covered) >= 5

    def test_bypass_techniques_included(self):
        """Test that bypass techniques are included when enabled."""
        payloads = self.generator.get_payloads(InjectionContext.TEXT_NODE)

        bypass_payloads = [p for p in payloads if p.bypass_technique]
        assert len(bypass_payloads) > 0

        techniques = [p.bypass_technique for p in bypass_payloads]
        assert 'case_variation' in techniques

    def test_bypass_techniques_excluded(self):
        """Test that bypass techniques are excluded when disabled."""
        gen = PayloadGenerator(include_bypass_techniques=False)
        payloads = gen.get_payloads(InjectionContext.TEXT_NODE)

        bypass_payloads = [p for p in payloads if p.bypass_technique]
        assert len(bypass_payloads) == 0

    def test_payload_has_description(self):
        """Test that all payloads have descriptions."""
        all_payloads = self.generator.get_all_payloads()

        for payload in all_payloads:
            assert payload.description
            assert len(payload.description) > 0

    def test_unique_markers(self):
        """Test that each payload group gets unique markers."""
        # Generate payloads twice
        payloads1 = self.generator.get_payloads(InjectionContext.TEXT_NODE)
        payloads2 = self.generator.get_payloads(InjectionContext.TEXT_NODE)

        # Extract markers from payloads
        markers1 = set()
        markers2 = set()

        for p in payloads1:
            if 'XSS_PROBE_' in p.value:
                for part in p.value.split('"'):
                    if 'XSS_PROBE_' in part:
                        markers1.add(part)

        for p in payloads2:
            if 'XSS_PROBE_' in p.value:
                for part in p.value.split('"'):
                    if 'XSS_PROBE_' in part:
                        markers2.add(part)

        # Markers should be different between calls
        assert len(markers1.intersection(markers2)) == 0

    def test_probe_payloads(self):
        """Test that probe payloads are generated correctly."""
        probes = self.generator.get_probe_payloads()

        assert len(probes) > 0
        assert any('"' in p for p in probes)
        assert any("'" in p for p in probes)
        assert any('<' in p for p in probes)
        assert any('>' in p for p in probes)


class TestInjectionContext:
    """Tests for InjectionContext enum."""

    def test_all_contexts_exist(self):
        """Test that all expected contexts are defined."""
        expected = [
            'TEXT_NODE', 'ATTRIBUTE_VALUE', 'ATTRIBUTE_NAME', 'TAG_NAME',
            'COMMENT', 'JS_STRING', 'JS_TEMPLATE', 'JS_CODE', 'URL_PARAMETER',
            'UNKNOWN'
        ]

        for name in expected:
            assert hasattr(InjectionContext, name)

    def test_context_count(self):
        """Test the number of contexts."""
        assert len(InjectionContext) == 10
