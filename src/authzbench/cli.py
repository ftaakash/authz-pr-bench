"""Command-line entry point."""

import argparse


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="authzbench")
    parser.add_subparsers(dest="cmd")
    parser.parse_args(argv)
    parser.print_help()
    return 0
