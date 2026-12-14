"""Find weak patterns inside a password.

Each finder returns a list of Match objects. A match marks a slice of the
password (start/end) that an attacker could guess far faster than random
characters, plus an estimate of how many bits that slice is really worth.
"""

from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
import math
import re

# Rows of a QWERTY keyboard, used to spot "qwerty", "asdf", "zxcv" and so on.
KEYBOARD_ROWS = ("`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./")

# Common "leetspeak" swaps people use to make a word look stronger.
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                      "7": "t", "@": "a", "$": "s", "!": "i"})


@dataclass(frozen=True)
class Match:
    kind: str      # "common", "word", "sequence", "keyboard", "repeat", "year"
    start: int
    end: int       # exclusive
    token: str
    bits: float    # how many bits of guessing this slice is worth

    @property
    def length(self):
        return self.end - self.start


@lru_cache(maxsize=None)
def _load(name):
    text = resources.files("passcheck.data").joinpath(name).read_text("utf-8")
    return tuple(line.strip().lower() for line in text.splitlines() if line.strip())


def common_passwords():
    """The bundled list, most common first."""
    return _load("common_passwords.txt")


@lru_cache(maxsize=None)
def _dictionary_words():
    words = set(_load("wordlist.txt"))
    words.update(w for w in common_passwords() if w.isalpha())
    return frozenset(w for w in words if len(w) >= 4)


def find_common(password):
    """Whole password (ignoring case and leetspeak) is on the common list."""
    candidates = {password.lower(), password.lower().translate(LEET)}
    for rank, known in enumerate(common_passwords(), start=1):
        if known in candidates:
            # Guessed within the first `rank` tries of a list attack.
            return [Match("common", 0, len(password), password, math.log2(rank + 1))]
    return []


def find_words(password):
    """Dictionary words hidden in the password, e.g. 'Dragon' in 'xDr4gon!'."""
    normal = password.lower().translate(LEET)
    words = _dictionary_words()
    bits_per_word = math.log2(len(words) + 1) + 1  # +1 bit for case / leet guess
    found = []
    i = 0
    while i < len(normal):
        best = None
        for j in range(len(normal), i + 3, -1):  # longest word first, min 4 chars
            if normal[i:j] in words:
                best = j
                break
        if best:
            found.append(Match("word", i, best, password[i:best], bits_per_word))
            i = best
        else:
            i += 1
    return found


def _runs(password, is_next, kind, min_len, bits_for):
    found = []
    i = 0
    while i < len(password) - 1:
        j = i + 1
        while j < len(password) and is_next(password[j - 1], password[j]):
            j += 1
        if j - i >= min_len:
            found.append(Match(kind, i, j, password[i:j], bits_for(j - i)))
            i = j
        else:
            i += 1
    return found


def find_repeats(password):
    """Runs of the same character, like 'aaaa' or '1111'."""
    return _runs(password, lambda a, b: a == b, "repeat", 3,
                 lambda n: math.log2(95) + math.log2(n))


def find_sequences(password):
    """Alphabet or number runs going up or down, like 'abcd' or '9876'."""
    found = []
    for step in (1, -1):
        def is_next(a, b, step=step):
            same_class = (a.isdigit() and b.isdigit()) or (a.isalpha() and b.isalpha())
            return same_class and ord(b.lower()) - ord(a.lower()) == step
        found += _runs(password, is_next, "sequence", 3,
                       lambda n: math.log2(36) + 1 + math.log2(n))
    return found


def find_keyboard(password):
    """Straight runs along a keyboard row, like 'qwerty' or 'lkjh'."""
    position = {}
    for r, row in enumerate(KEYBOARD_ROWS):
        for c, ch in enumerate(row):
            position[ch] = (r, c)

    def is_next(a, b):
        pa, pb = position.get(a.lower()), position.get(b.lower())
        return bool(pa and pb and pa[0] == pb[0] and abs(pa[1] - pb[1]) == 1)

    return _runs(password, is_next, "keyboard", 4,
                 lambda n: math.log2(47) + 1 + math.log2(n))


def find_years(password):
    """Years from 1900 to 2099, which people often add to the end."""
    return [Match("year", m.start(), m.end(), m.group(), math.log2(200))
            for m in re.finditer(r"(?:19|20)\d\d", password)]


FINDERS = (find_common, find_words, find_sequences, find_keyboard,
           find_repeats, find_years)


def find_all(password):
    """Every pattern any finder spotted (they may overlap)."""
    matches = []
    for finder in FINDERS:
        matches.extend(finder(password))
    return matches
