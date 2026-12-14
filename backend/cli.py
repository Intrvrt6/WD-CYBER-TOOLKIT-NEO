"""Command-line entrypoint for WD Cyber Toolkit NEO."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

import uvicorn

from backend import capabilities, config, database


def _serve(args: argparse.Namespace) -> int:
    uvicorn.run(
        "backend.main:app",
        host=args.host,
        port=args.port,
        log_level=args.log_level,
        reload=args.reload,
    )
    return 0


def _init(_args: argparse.Namespace) -> int:
    config.ensure_dirs()
    database.init_db()
    print(f"Database initialized: {config.DATABASE_URL}")
    return 0


def _caps(_args: argparse.Namespace) -> int:
    json.dump(capabilities.report(), sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")
    return 0


def _test(args: argparse.Namespace) -> int:
    command = [sys.executable, "-m", "pytest", "tests/"]
    command.extend(args.pytest_args)
    return subprocess.call(command)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wd-neo",
        description="Run and inspect WD Cyber Toolkit NEO.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve = subparsers.add_parser("serve", help="start the API and web console")
    serve.add_argument("--host", default=os.environ.get("WD_HOST", "127.0.0.1"))
    serve.add_argument("--port", type=int, default=int(os.environ.get("WD_PORT", "8000")))
    serve.add_argument("--reload", action="store_true", help="enable uvicorn reload mode")
    serve.add_argument("--log-level", default="info", choices=["critical", "error", "warning", "info", "debug", "trace"])
    serve.set_defaults(handler=_serve)

    init = subparsers.add_parser("init", help="initialize data directories and the database")
    init.set_defaults(handler=_init)

    caps = subparsers.add_parser("caps", help="print detected platform capabilities")
    caps.set_defaults(handler=_caps)

    test = subparsers.add_parser("test", help="run the test suite")
    test.add_argument("pytest_args", nargs=argparse.REMAINDER)
    test.set_defaults(handler=_test)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
