"""Serve MCP, check readiness or run a policy check in CI."""

import json
import sys
import threading
import time
from pathlib import Path

import httpx
from pydantic import ValidationError


# Import mcp only when needed so stdio usage of server.py is unchanged
def _run_serve() -> None:
    from .server import mcp
    mcp.run(
        transport="streamable-http",
        host="0.0.0.0",
        port=8000,
        path="/mcp",
    )


def _wait_for_port(port: int, timeout_seconds: float = 10.0) -> bool:
    start = time.monotonic()
    while time.monotonic() - start < timeout_seconds:
        try:
            with httpx.Client(timeout=2.0) as client:
                r = client.get(f"http://127.0.0.1:{port}/health")
                if r.status_code == 200:
                    data = r.json()
                    if data.get("status") == "ok":
                        return True
        except Exception:
            pass
        time.sleep(0.2)
    return False


def run_serve() -> None:
    _run_serve()


def run_smoke() -> None:
    """Quick readiness check: start server in background, GET /health, exit 0 or 1."""
    server_thread = threading.Thread(target=_run_serve, daemon=True)
    server_thread.start()
    if _wait_for_port(8000):
        print("smoke: ok — /health returned 200 and status ok", file=sys.stderr)
        sys.exit(0)
    print(
        "smoke: error — server did not respond on port 8000 /health within timeout. "
        "Check that the image starts correctly and no other process uses port 8000.",
        file=sys.stderr,
    )
    sys.exit(1)


def run_ci_check(args: list[str]) -> int:
    """Print one MCP policy report. Exit 2 takes precedence over violations."""
    if len(args) not in (1, 2) or any(not arg.strip() for arg in args):
        print("Usage: ci-check PROJECT [POLICY]", file=sys.stderr)
        return 2

    try:
        from .config import settings
        from .server import check_policy_compliance

        if settings.demo_mode:
            print("ci-check requires DEMO_MODE=false", file=sys.stderr)
            return 2
        report = check_policy_compliance(*args)
    except Exception as exc:
        print(f"ci-check: {exc}", file=sys.stderr)
        return 2

    if not report["packages_checked"]:
        print("ci-check: no dependencies found", file=sys.stderr)
        return 2
    print(json.dumps(report))
    if report["vulnerability_scan_status"] != "ok":
        print("ci-check: vulnerability check did not complete", file=sys.stderr)
        return 2
    return 0 if report["compliant"] else 1


def _read_report(filename: str) -> dict:
    from .config import settings
    from .server import _validate_allowed_base_path

    if len(filename) > settings.max_input_path_length:
        raise ValueError("Report path too long")
    path = Path(filename).expanduser().resolve(strict=True)
    _validate_allowed_base_path(path)
    if not path.is_file():
        raise ValueError("Expected a regular report file")
    limit = 10 * 1024 * 1024
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Report exceeds 10 MiB")
    return json.loads(raw.decode("utf-8"))


def run_compare_reports(args: list[str]) -> int:
    if len(args) != 2:
        print("Usage: compare-reports BEFORE.json AFTER.json", file=sys.stderr)
        return 2
    try:
        from .core.report_diff import compare_reports

        diff = compare_reports(_read_report(args[0]), _read_report(args[1]))
    except (OSError, ValueError, RuntimeError) as exc:
        # Validation errors may include the untrusted report body.
        reason = "Invalid report structure" if isinstance(exc, ValidationError) else str(exc)
        print(f"compare-reports: {reason}", file=sys.stderr)
        return 2
    print(json.dumps(diff))
    return 0


def main() -> None:
    if len(sys.argv) < 2:
        cmd = "serve"
    else:
        cmd = sys.argv[1].strip().lower()
    if cmd == "serve":
        run_serve()
    elif cmd == "smoke":
        run_smoke()
    elif cmd == "ci-check":
        sys.exit(run_ci_check(sys.argv[2:]))
    elif cmd == "compare-reports":
        sys.exit(run_compare_reports(sys.argv[2:]))
    else:
        print(
            f"Unknown command: {cmd!r}. Use 'serve', 'smoke', 'ci-check' or 'compare-reports'.",
            file=sys.stderr,
        )
        sys.exit(2)


if __name__ == "__main__":
    main()
