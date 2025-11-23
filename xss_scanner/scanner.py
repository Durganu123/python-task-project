"""
XSSScanner - Main scanning engine for reflected XSS detection.

This module handles HTTP requests, payload injection, and reflection detection.
"""

import asyncio
import requests

try:
    import aiohttp
    AIOHTTP_AVAILABLE = True
except ImportError:
    aiohttp = None
    AIOHTTP_AVAILABLE = False
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any, Set
from urllib.parse import urlencode, urlparse, parse_qs, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
import json

from .payload_generator import PayloadGenerator, InjectionContext, Payload
from .context_detector import ContextDetector, ReflectionPoint


@dataclass
class ScanResult:
    """Represents the result of scanning a single parameter with a payload."""
    url: str
    parameter: str
    method: str
    payload: Payload
    reflected: bool
    reflection_count: int
    response_code: int
    response_length: int
    contexts_found: List[ReflectionPoint] = field(default_factory=list)
    error: Optional[str] = None

    def __repr__(self) -> str:
        status = "REFLECTED" if self.reflected else "not reflected"
        return f"ScanResult({self.parameter}={self.payload.value[:30]}... -> {status})"


@dataclass
class ScanConfig:
    """Configuration for the scanner."""
    url: str
    parameters: List[str]
    method: str = "GET"
    contexts: List[InjectionContext] = field(default_factory=list)
    auto_detect_context: bool = True
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    data: Optional[Dict[str, str]] = None  # For POST body
    json_body: bool = False  # Use JSON body for POST
    timeout: int = 10
    threads: int = 5
    use_async: bool = False
    verify_ssl: bool = True
    follow_redirects: bool = True
    include_bypass_payloads: bool = True


class XSSScanner:
    """
    Main XSS scanning engine.

    This class orchestrates the scanning process:
    1. Optionally probes for context detection
    2. Generates appropriate payloads for detected/specified contexts
    3. Injects payloads into parameters
    4. Detects reflections in responses
    5. Collects and returns results
    """

    def __init__(self, config: ScanConfig):
        """
        Initialize the scanner with configuration.

        Args:
            config: ScanConfig object with scan parameters
        """
        self.config = config
        self.payload_generator = PayloadGenerator(
            include_bypass_techniques=config.include_bypass_payloads
        )
        self.context_detector = ContextDetector()
        self.results: List[ScanResult] = []
        self._session: Optional[requests.Session] = None
        self._scanned_count = 0
        self._total_payloads = 0

    @property
    def session(self) -> requests.Session:
        """Lazy-loaded requests session."""
        if self._session is None:
            self._session = requests.Session()
            self._session.headers.update(self.config.headers)
            self._session.cookies.update(self.config.cookies)
            self._session.verify = self.config.verify_ssl
        return self._session

    def scan(self, progress_callback: Optional[callable] = None) -> List[ScanResult]:
        """
        Execute the XSS scan.

        Args:
            progress_callback: Optional callback function(current, total, message)

        Returns:
            List of ScanResult objects
        """
        self.results = []

        # Step 1: Context detection (if enabled)
        contexts = self._determine_contexts(progress_callback)

        # Step 2: Generate payloads for detected contexts
        payloads = self._get_payloads_for_contexts(contexts)
        self._total_payloads = len(payloads) * len(self.config.parameters)

        if progress_callback:
            progress_callback(0, self._total_payloads,
                            f"Starting scan with {len(payloads)} payloads for {len(self.config.parameters)} parameters")

        # Step 3: Execute scans
        if self.config.use_async:
            self.results = asyncio.run(self._scan_async(payloads, progress_callback))
        elif self.config.threads > 1:
            self.results = self._scan_threaded(payloads, progress_callback)
        else:
            self.results = self._scan_sequential(payloads, progress_callback)

        return self.results

    def _determine_contexts(
        self,
        progress_callback: Optional[callable] = None
    ) -> List[InjectionContext]:
        """Determine which contexts to test."""
        if self.config.contexts:
            return self.config.contexts

        if not self.config.auto_detect_context:
            return [InjectionContext.UNKNOWN]

        if progress_callback:
            progress_callback(0, 0, "Probing for context detection...")

        detected_contexts: Set[InjectionContext] = set()

        # Send probe requests for each parameter
        for param in self.config.parameters:
            probe_value = f"XSSPROBE_{param}_MARKER"

            try:
                response = self._send_request(param, probe_value)
                if response and probe_value in response.text:
                    points = self.context_detector.detect_context(
                        response.text, probe_value
                    )
                    for point in points:
                        detected_contexts.add(point.context)
            except Exception:
                pass  # Continue with other parameters

        if not detected_contexts:
            detected_contexts.add(InjectionContext.UNKNOWN)

        if progress_callback:
            ctx_names = [c.name for c in detected_contexts]
            progress_callback(0, 0, f"Detected contexts: {', '.join(ctx_names)}")

        return list(detected_contexts)

    def _get_payloads_for_contexts(
        self,
        contexts: List[InjectionContext]
    ) -> List[Payload]:
        """Get deduplicated payloads for the specified contexts."""
        payloads = []
        seen_values = set()

        for context in contexts:
            for payload in self.payload_generator.get_payloads(context):
                if payload.value not in seen_values:
                    seen_values.add(payload.value)
                    payloads.append(payload)

        return payloads

    def _scan_sequential(
        self,
        payloads: List[Payload],
        progress_callback: Optional[callable] = None
    ) -> List[ScanResult]:
        """Execute scans sequentially."""
        results = []

        for param in self.config.parameters:
            for payload in payloads:
                self._scanned_count += 1
                if progress_callback:
                    progress_callback(
                        self._scanned_count,
                        self._total_payloads,
                        f"Testing {param} with {payload.context.name} payload"
                    )

                result = self._test_payload(param, payload)
                results.append(result)

        return results

    def _scan_threaded(
        self,
        payloads: List[Payload],
        progress_callback: Optional[callable] = None
    ) -> List[ScanResult]:
        """Execute scans using thread pool."""
        results = []
        tasks = [
            (param, payload)
            for param in self.config.parameters
            for payload in payloads
        ]

        with ThreadPoolExecutor(max_workers=self.config.threads) as executor:
            futures = {
                executor.submit(self._test_payload, param, payload): (param, payload)
                for param, payload in tasks
            }

            for future in as_completed(futures):
                self._scanned_count += 1
                param, payload = futures[future]

                if progress_callback:
                    progress_callback(
                        self._scanned_count,
                        self._total_payloads,
                        f"Testing {param} with {payload.context.name} payload"
                    )

                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    results.append(ScanResult(
                        url=self.config.url,
                        parameter=param,
                        method=self.config.method,
                        payload=payload,
                        reflected=False,
                        reflection_count=0,
                        response_code=0,
                        response_length=0,
                        error=str(e)
                    ))

        return results

    async def _scan_async(
        self,
        payloads: List[Payload],
        progress_callback: Optional[callable] = None
    ) -> List[ScanResult]:
        """Execute scans asynchronously."""
        results = []

        connector = aiohttp.TCPConnector(
            limit=self.config.threads,
            ssl=self.config.verify_ssl
        )

        async with aiohttp.ClientSession(
            connector=connector,
            headers=self.config.headers,
            cookies=self.config.cookies
        ) as session:
            tasks = []
            for param in self.config.parameters:
                for payload in payloads:
                    tasks.append(
                        self._test_payload_async(session, param, payload)
                    )

            for coro in asyncio.as_completed(tasks):
                result = await coro
                results.append(result)
                self._scanned_count += 1

                if progress_callback:
                    progress_callback(
                        self._scanned_count,
                        self._total_payloads,
                        f"Completed {self._scanned_count}/{self._total_payloads}"
                    )

        return results

    def _test_payload(self, parameter: str, payload: Payload) -> ScanResult:
        """Test a single payload against a parameter."""
        try:
            response = self._send_request(parameter, payload.value)

            if response is None:
                error_msg = getattr(self, '_last_error', 'No response received')
                return ScanResult(
                    url=self.config.url,
                    parameter=parameter,
                    method=self.config.method,
                    payload=payload,
                    reflected=False,
                    reflection_count=0,
                    response_code=0,
                    response_length=0,
                    error=error_msg
                )

            # Detect reflection
            reflected, count, contexts = self._detect_reflection(
                response.text, payload.value
            )

            return ScanResult(
                url=self.config.url,
                parameter=parameter,
                method=self.config.method,
                payload=payload,
                reflected=reflected,
                reflection_count=count,
                response_code=response.status_code,
                response_length=len(response.text),
                contexts_found=contexts
            )

        except requests.RequestException as e:
            return ScanResult(
                url=self.config.url,
                parameter=parameter,
                method=self.config.method,
                payload=payload,
                reflected=False,
                reflection_count=0,
                response_code=0,
                response_length=0,
                error=str(e)
            )

    async def _test_payload_async(
        self,
        session: aiohttp.ClientSession,
        parameter: str,
        payload: Payload
    ) -> ScanResult:
        """Test a single payload asynchronously."""
        try:
            url, data = self._prepare_request(parameter, payload.value)

            if self.config.method.upper() == "GET":
                async with session.get(
                    url,
                    allow_redirects=self.config.follow_redirects,
                    timeout=aiohttp.ClientTimeout(total=self.config.timeout)
                ) as response:
                    text = await response.text()
                    status = response.status
            else:
                if self.config.json_body:
                    async with session.post(
                        url,
                        json=data,
                        allow_redirects=self.config.follow_redirects,
                        timeout=aiohttp.ClientTimeout(total=self.config.timeout)
                    ) as response:
                        text = await response.text()
                        status = response.status
                else:
                    async with session.post(
                        url,
                        data=data,
                        allow_redirects=self.config.follow_redirects,
                        timeout=aiohttp.ClientTimeout(total=self.config.timeout)
                    ) as response:
                        text = await response.text()
                        status = response.status

            reflected, count, contexts = self._detect_reflection(text, payload.value)

            return ScanResult(
                url=self.config.url,
                parameter=parameter,
                method=self.config.method,
                payload=payload,
                reflected=reflected,
                reflection_count=count,
                response_code=status,
                response_length=len(text),
                contexts_found=contexts
            )

        except Exception as e:
            return ScanResult(
                url=self.config.url,
                parameter=parameter,
                method=self.config.method,
                payload=payload,
                reflected=False,
                reflection_count=0,
                response_code=0,
                response_length=0,
                error=str(e)
            )

    def _send_request(
        self,
        parameter: str,
        value: str
    ) -> Optional[requests.Response]:
        """Send an HTTP request with the payload."""
        url, data = self._prepare_request(parameter, value)

        try:
            if self.config.method.upper() == "GET":
                response = self.session.get(
                    url,
                    timeout=self.config.timeout,
                    allow_redirects=self.config.follow_redirects
                )
            else:
                if self.config.json_body:
                    response = self.session.post(
                        url,
                        json=data,
                        timeout=self.config.timeout,
                        allow_redirects=self.config.follow_redirects
                    )
                else:
                    response = self.session.post(
                        url,
                        data=data,
                        timeout=self.config.timeout,
                        allow_redirects=self.config.follow_redirects
                    )

            return response

        except requests.RequestException as e:
            # Store error for debugging
            self._last_error = str(e)
            return None

    def _prepare_request(
        self,
        parameter: str,
        value: str
    ) -> tuple:
        """Prepare the request URL and data based on method."""
        base_data = dict(self.config.data) if self.config.data else {}

        # Set the payload for the target parameter
        base_data[parameter] = value

        if self.config.method.upper() == "GET":
            # For GET, append parameters to URL
            parsed = urlparse(self.config.url)
            existing_params = parse_qs(parsed.query)

            # Merge with existing query params
            for key, values in existing_params.items():
                if key not in base_data:
                    base_data[key] = values[0] if len(values) == 1 else values

            query_string = urlencode(base_data)
            url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            if query_string:
                url += f"?{query_string}"

            return url, None
        else:
            # For POST, return base URL and data
            return self.config.url, base_data

    def _detect_reflection(
        self,
        response_body: str,
        payload_value: str
    ) -> tuple:
        """
        Detect if the payload is reflected in the response.

        Uses substring matching for detection, with context analysis
        to understand where the reflection occurs.

        Returns:
            Tuple of (reflected: bool, count: int, contexts: List[ReflectionPoint])
        """
        # Simple substring match
        count = response_body.count(payload_value)
        reflected = count > 0

        contexts = []
        if reflected:
            # Analyze the context of each reflection
            contexts = self.context_detector.detect_context(
                response_body, payload_value
            )

        return reflected, count, contexts

    def get_reflected_results(self) -> List[ScanResult]:
        """Get only the results where payloads were reflected."""
        return [r for r in self.results if r.reflected]

    def get_statistics(self) -> Dict[str, Any]:
        """Get scan statistics."""
        reflected = self.get_reflected_results()
        unique_params = set(r.parameter for r in reflected)
        contexts_found = set()
        for r in reflected:
            for ctx in r.contexts_found:
                contexts_found.add(ctx.context.name)

        return {
            'total_requests': len(self.results),
            'total_reflected': len(reflected),
            'parameters_scanned': len(self.config.parameters),
            'parameters_vulnerable': len(unique_params),
            'vulnerable_parameters': list(unique_params),
            'contexts_found': list(contexts_found),
            'errors': len([r for r in self.results if r.error]),
        }

    def close(self):
        """Close the session."""
        if self._session:
            self._session.close()
            self._session = None
