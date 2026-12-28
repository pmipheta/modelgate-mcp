from __future__ import annotations

import threading
import time
from collections import Counter


class MetricsRegistry:
    """Thread-safe in-process Prometheus text counters."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started = time.time()
        self._tool_calls: Counter[tuple[str, str, str]] = Counter()
        self._http_requests: Counter[tuple[str, str, int]] = Counter()

    def inc_tool(self, tool: str, role: str, ok: bool) -> None:
        with self._lock:
            self._tool_calls[(tool, role, "ok" if ok else "error")] += 1

    def inc_http(self, method: str, path: str, status: int) -> None:
        with self._lock:
            self._http_requests[(method, path, status)] += 1

    def render(self) -> str:
        with self._lock:
            tool_items = sorted(self._tool_calls.items())
            http_items = sorted(self._http_requests.items())
            uptime = time.time() - self._started
        lines = [
            "# HELP modelgate_tool_calls_total Tool calls by tool, role and outcome.",
            "# TYPE modelgate_tool_calls_total counter",
        ]
        for (tool, role, outcome), count in tool_items:
            lines.append(
                f'modelgate_tool_calls_total{{tool="{tool}",role="{role}",outcome="{outcome}"}} {count}'
            )
        lines += [
            "# HELP modelgate_http_requests_total HTTP requests by method, path group and status.",
            "# TYPE modelgate_http_requests_total counter",
        ]
        for (method, path, status), count in http_items:
            lines.append(
                f'modelgate_http_requests_total{{method="{method}",path="{path}",status="{status}"}} {count}'
            )
        lines += [
            "# HELP modelgate_uptime_seconds Process uptime in seconds.",
            "# TYPE modelgate_uptime_seconds gauge",
            f"modelgate_uptime_seconds {uptime:.3f}",
            "# HELP modelgate_build_info Build information.",
            "# TYPE modelgate_build_info gauge",
            'modelgate_build_info{name="modelgate-mcp"} 1',
            "",
        ]
        return "\n".join(lines)
