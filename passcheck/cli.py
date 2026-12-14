"""Command-line interface: `passcheck check` and `passcheck generate`."""

import argparse
import getpass
import json
import sys

from . import __version__
from .breach import BreachCheckError, times_breached
from .generate import passphrase, random_password
from .strength import check

BAR_COLOURS = ("\033[31m", "\033[31m", "\033[33m", "\033[32m", "\033[32m")
RESET = "\033[0m"


def _colour(enabled, code, text):
    return f"{code}{text}{RESET}" if enabled else text


def print_report(result, colour=True, out=sys.stdout):
    filled = result.score + 1
    bar = "#" * (filled * 4) + "-" * ((5 - filled) * 4)
    code = BAR_COLOURS[result.score]
    print(f"Strength:   [{_colour(colour, code, bar)}] {_colour(colour, code, result.label)} "
          f"({result.score}/4)", file=out)
    print(f"Length:     {result.password_length} characters", file=out)
    print(f"Entropy:    ~{result.bits:.0f} bits", file=out)
    print(f"Crack time: {result.crack_time} (offline attack, 10 billion guesses/s)", file=out)
    if result.patterns:
        kinds = ", ".join(sorted({m.kind for m in result.patterns}))
        print(f"Weak spots: {kinds}", file=out)
    if result.feedback:
        print("Tips:", file=out)
        for tip in result.feedback:
            print(f"  - {tip}", file=out)


def _read_password(args):
    if args.password is not None:
        print("Warning: passwords typed as arguments end up in your shell history.",
              file=sys.stderr)
        return args.password
    if args.stdin or not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    return getpass.getpass("Password (hidden): ")


def cmd_check(args):
    password = _read_password(args)
    result = check(password)

    breached = None
    if args.breach and password:
        try:
            breached = times_breached(password)
        except BreachCheckError as err:
            print(f"Breach check skipped: {err}", file=sys.stderr)
        if breached:
            # A leaked password is on attackers' lists, whatever its entropy.
            result.score = 0
            result.label = "Very weak"
            result.feedback.insert(0, f"Seen {breached:,} times in data breaches. Don't use it anywhere.")

    if args.json:
        data = result.to_dict()
        if args.breach:
            data["times_breached"] = breached
        print(json.dumps(data, indent=2))
    else:
        print_report(result, colour=sys.stdout.isatty() and not args.no_colour)
        if breached == 0:
            print("Breaches:   not found in known breaches")
        elif breached:
            print(f"Breaches:   found {breached:,} times")
    # Exit code 1 if the password is below the required score, handy in scripts.
    return 0 if result.score >= args.min_score else 1


def cmd_generate(args):
    for _ in range(max(args.count, 1)):
        if args.words:
            secret, bits = passphrase(args.words, args.separator, args.capitalise)
        else:
            secret, bits = random_password(args.length, symbols=not args.no_symbols)
        print(secret)
        print(f"  ~{bits:.0f} bits of randomness", file=sys.stderr)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="passcheck",
        description="Check how strong a password really is, and generate better ones.")
    parser.add_argument("--version", action="version", version=f"passcheck {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="analyse a password (asks for it hidden by default)")
    p.add_argument("password", nargs="?", help="password to check (not recommended, see --stdin)")
    p.add_argument("--stdin", action="store_true", help="read the password from standard input")
    p.add_argument("--json", action="store_true", help="print the result as JSON")
    p.add_argument("--min-score", type=int, default=3, choices=range(0, 5),
                   help="exit with code 1 if the score is lower (default 3)")
    p.add_argument("--no-colour", action="store_true", help="plain text output")
    p.add_argument("--breach", action="store_true",
                   help="also check Have I Been Pwned (sends only 5 characters of a hash)")
    p.set_defaults(func=cmd_check)

    g = sub.add_parser("generate", help="make a strong random password or passphrase")
    g.add_argument("--length", type=int, default=16, help="password length (default 16)")
    g.add_argument("--no-symbols", action="store_true", help="letters and digits only")
    g.add_argument("--words", type=int, metavar="N",
                   help="make a passphrase of N random words instead")
    g.add_argument("--separator", default="-", help="between passphrase words (default '-')")
    g.add_argument("--capitalise", action="store_true", help="capitalise passphrase words")
    g.add_argument("--count", type=int, default=1, help="how many to make (default 1)")
    g.set_defaults(func=cmd_generate)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ValueError as err:
        print(f"passcheck: error: {err}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
