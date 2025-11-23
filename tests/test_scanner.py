"""
Tests for XSSScanner class.
"""

import pytest
from unittest.mock import Mock, patch, MagicMock
import requests

from xss_scanner.scanner import XSSScanner, ScanConfig, ScanResult
from xss_scanner.payload_generator import InjectionContext, Payload


class TestScanConfig:
    """Tests for ScanConfig dataclass."""

    def test_default_config(self):
        """Test default configuration values."""
        config = ScanConfig(
            url='http://example.com',
            parameters=['q']
        )

        assert config.method == 'GET'
        assert config.auto_detect_context == True
        assert config.timeout == 10
        assert config.threads == 5
        assert config.verify_ssl == True

    def test_custom_config(self):
        """Test custom configuration."""
        config = ScanConfig(
            url='http://example.com',
            parameters=['q', 'page'],
            method='POST',
            headers={'Authorization': 'Bearer token'},
            cookies={'session': 'abc'},
            timeout=30,
            threads=10
        )

        assert config.method == 'POST'
        assert config.headers['Authorization'] == 'Bearer token'
        assert config.cookies['session'] == 'abc'
        assert config.timeout == 30
        assert config.threads == 10


class TestScanResult:
    """Tests for ScanResult dataclass."""

    def test_scan_result_reflected(self):
        """Test ScanResult for reflected payload."""
        payload = Payload(
            value='<script>alert(1)</script>',
            context=InjectionContext.TEXT_NODE,
            description='Test payload'
        )

        result = ScanResult(
            url='http://example.com',
            parameter='q',
            method='GET',
            payload=payload,
            reflected=True,
            reflection_count=2,
            response_code=200,
            response_length=1000
        )

        assert result.reflected == True
        assert result.reflection_count == 2
        assert 'REFLECTED' in repr(result)

    def test_scan_result_not_reflected(self):
        """Test ScanResult for non-reflected payload."""
        payload = Payload(
            value='test',
            context=InjectionContext.TEXT_NODE,
            description='Test'
        )

        result = ScanResult(
            url='http://example.com',
            parameter='q',
            method='GET',
            payload=payload,
            reflected=False,
            reflection_count=0,
            response_code=200,
            response_length=500
        )

        assert result.reflected == False
        assert 'not reflected' in repr(result)


class TestXSSScanner:
    """Tests for XSSScanner class."""

    def test_scanner_initialization(self):
        """Test scanner initialization."""
        config = ScanConfig(
            url='http://example.com',
            parameters=['q']
        )
        scanner = XSSScanner(config)

        assert scanner.config == config
        assert scanner.payload_generator is not None
        assert scanner.context_detector is not None

    @patch('requests.Session')
    def test_prepare_get_request(self, mock_session):
        """Test URL preparation for GET request."""
        config = ScanConfig(
            url='http://example.com/search',
            parameters=['q'],
            method='GET'
        )
        scanner = XSSScanner(config)

        url, data = scanner._prepare_request('q', '<script>alert(1)</script>')

        assert 'q=' in url
        assert 'example.com' in url
        assert data is None

    @patch('requests.Session')
    def test_prepare_post_request(self, mock_session):
        """Test data preparation for POST request."""
        config = ScanConfig(
            url='http://example.com/api',
            parameters=['data'],
            method='POST'
        )
        scanner = XSSScanner(config)

        url, data = scanner._prepare_request('data', 'payload')

        assert url == 'http://example.com/api'
        assert data == {'data': 'payload'}

    def test_detect_reflection_found(self):
        """Test reflection detection when payload is found."""
        config = ScanConfig(
            url='http://example.com',
            parameters=['q']
        )
        scanner = XSSScanner(config)

        response_body = '<p>You searched for: <script>alert(1)</script></p>'
        payload = '<script>alert(1)</script>'

        reflected, count, contexts = scanner._detect_reflection(response_body, payload)

        assert reflected == True
        assert count == 1

    def test_detect_reflection_not_found(self):
        """Test reflection detection when payload is not found."""
        config = ScanConfig(
            url='http://example.com',
            parameters=['q']
        )
        scanner = XSSScanner(config)

        response_body = '<p>You searched for: safe</p>'
        payload = '<script>alert(1)</script>'

        reflected, count, contexts = scanner._detect_reflection(response_body, payload)

        assert reflected == False
        assert count == 0

    def test_detect_reflection_multiple(self):
        """Test reflection detection with multiple occurrences."""
        config = ScanConfig(
            url='http://example.com',
            parameters=['q']
        )
        scanner = XSSScanner(config)

        response_body = 'test test test'
        payload = 'test'

        reflected, count, contexts = scanner._detect_reflection(response_body, payload)

        assert reflected == True
        assert count == 3

    def test_get_reflected_results(self):
        """Test filtering for reflected results."""
        config = ScanConfig(
            url='http://example.com',
            parameters=['q']
        )
        scanner = XSSScanner(config)

        payload1 = Payload('p1', InjectionContext.TEXT_NODE, 'test')
        payload2 = Payload('p2', InjectionContext.TEXT_NODE, 'test')

        scanner.results = [
            ScanResult('url', 'q', 'GET', payload1, True, 1, 200, 100),
            ScanResult('url', 'q', 'GET', payload2, False, 0, 200, 100),
        ]

        reflected = scanner.get_reflected_results()

        assert len(reflected) == 1
        assert reflected[0].payload.value == 'p1'

    def test_get_statistics(self):
        """Test statistics generation."""
        config = ScanConfig(
            url='http://example.com',
            parameters=['q', 'p']
        )
        scanner = XSSScanner(config)

        payload = Payload('test', InjectionContext.TEXT_NODE, 'test')

        scanner.results = [
            ScanResult('url', 'q', 'GET', payload, True, 1, 200, 100),
            ScanResult('url', 'q', 'GET', payload, False, 0, 200, 100),
            ScanResult('url', 'p', 'GET', payload, True, 2, 200, 100),
        ]

        stats = scanner.get_statistics()

        assert stats['total_requests'] == 3
        assert stats['total_reflected'] == 2
        assert stats['parameters_vulnerable'] == 2
        assert 'q' in stats['vulnerable_parameters']
        assert 'p' in stats['vulnerable_parameters']

    def test_close_session(self):
        """Test session cleanup."""
        config = ScanConfig(
            url='http://example.com',
            parameters=['q']
        )
        scanner = XSSScanner(config)

        # Access session to create it
        _ = scanner.session

        scanner.close()

        assert scanner._session is None
