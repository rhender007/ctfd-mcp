from __future__ import annotations

from .cli import main as _cli_main


def main() -> int:
    """Console entry point: `ctfd-mcp` (the server) and its subcommands."""
    return _cli_main()


if __name__ == "__main__":
    raise SystemExit(main())
