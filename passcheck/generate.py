"""Generate strong passwords and passphrases.

Uses the `secrets` module (a cryptographically secure random source),
never `random`, which is predictable and not meant for security.
"""

import math
import secrets
import string

from .patterns import _load

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"


def random_password(length=16, symbols=True):
    """A random password with at least one of each character type."""
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append(SYMBOLS)
    if length < len(groups):
        raise ValueError(f"length must be at least {len(groups)}")

    alphabet = "".join(groups)
    chars = [secrets.choice(g) for g in groups]  # guarantee each type
    chars += [secrets.choice(alphabet) for _ in range(length - len(groups))]
    # Shuffle so the guaranteed characters aren't always at the start.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    password = "".join(chars)
    return password, length * math.log2(len(alphabet))


def passphrase(words=8, separator="-", capitalise=False):
    """Random words from the bundled 256-word list (8 bits per word)."""
    if words < 1:
        raise ValueError("words must be at least 1")
    wordlist = _load("wordlist.txt")
    chosen = [secrets.choice(wordlist) for _ in range(words)]
    if capitalise:
        chosen = [w.capitalize() for w in chosen]
    return separator.join(chosen), words * math.log2(len(wordlist))
