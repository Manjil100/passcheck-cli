"""Turn a password into an entropy estimate, a 0-4 score and advice.

The idea (a simplified version of what tools like zxcvbn do):

1. A random character is worth log2(pool size) bits, where the pool is the
   set of character types used (lowercase, uppercase, digits, symbols).
2. A weak pattern (a word, "1234", "qwerty", a year...) is worth far fewer
   bits than the same number of random characters.
3. We pick the cheapest way to "explain" the password as a mix of random
   characters and patterns, using dynamic programming. The total cost is
   the estimated entropy: roughly how many guesses (2 ** bits) it would take.
"""

from dataclasses import dataclass, field
import math
import string

from .patterns import find_all

# Offline attack on a fast hash (e.g. a leaked MD5/SHA-1 database).
GUESSES_PER_SECOND = 10_000_000_000

LABELS = ("Very weak", "Weak", "Fair", "Strong", "Very strong")
# Minimum bits needed for scores 1, 2, 3 and 4.
THRESHOLDS = (28, 40, 60, 80)


@dataclass
class Result:
    password_length: int
    pool_size: int
    bits: float
    score: int
    label: str
    crack_time: str
    patterns: list = field(default_factory=list)
    feedback: list = field(default_factory=list)

    def to_dict(self):
        return {
            "length": self.password_length,
            "pool_size": self.pool_size,
            "entropy_bits": round(self.bits, 1),
            "score": self.score,
            "label": self.label,
            "offline_crack_time": self.crack_time,
            "patterns": [{"type": m.kind, "text_length": m.length} for m in self.patterns],
            "feedback": self.feedback,
        }


def pool_size(password):
    """How many different characters an attacker must try per position."""
    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c in string.digits for c in password):
        pool += 10
    if any(c in string.punctuation or c == " " for c in password):
        pool += 33
    if any(ord(c) > 127 for c in password):
        pool += 100  # rough allowance for accented letters, emoji, etc.
    return max(pool, 1)


def _cheapest_cover(password, matches, char_bits):
    """Dynamic programming: lowest-bit way to build the password.

    best[i] = fewest bits needed to produce password[:i].
    """
    n = len(password)
    best = [0.0] + [math.inf] * n
    used = [None] * (n + 1)
    ending_at = {}
    for m in matches:
        ending_at.setdefault(m.end, []).append(m)

    for i in range(1, n + 1):
        best[i] = best[i - 1] + char_bits
        used[i] = None
        for m in ending_at.get(i, ()):
            if best[m.start] + m.bits < best[i]:
                best[i] = best[m.start] + m.bits
                used[i] = m

    # Walk back to find which patterns were used.
    chosen, i = [], n
    while i > 0:
        if used[i]:
            chosen.append(used[i])
            i = used[i].start
        else:
            i -= 1
    return best[n], list(reversed(chosen))


def human_time(seconds):
    if seconds < 1:
        return "instantly"
    units = (("century", 3_153_600_000), ("year", 31_536_000), ("month", 2_592_000),
             ("day", 86_400), ("hour", 3_600), ("minute", 60), ("second", 1))
    for name, size in units:
        if seconds >= size:
            amount = seconds / size
            if name == "century" and amount >= 1000:
                return "more than 1,000 centuries"
            amount = int(amount)
            plural = "centuries" if name == "century" else name + "s"
            return f"{amount:,} {name if amount == 1 else plural}"
    return "instantly"


def _feedback(password, chosen, score):
    tips = []
    # Pattern warnings only matter if they actually make the password weak.
    # A long passphrase is made of words on purpose and is still strong.
    kinds = {m.kind for m in chosen} if score < 3 else set()
    if "common" in kinds:
        tips.append("This is one of the most common passwords. Never use it.")
    if "word" in kinds:
        tips.append("Contains a dictionary word. Swapping letters for symbols (a -> @) doesn't fool attackers.")
    if "keyboard" in kinds:
        tips.append("Avoid keyboard runs like 'qwerty' or 'asdf'.")
    if "sequence" in kinds:
        tips.append("Avoid sequences like 'abc' or '1234'.")
    if "repeat" in kinds:
        tips.append("Avoid repeated characters like 'aaa'.")
    if "year" in kinds:
        tips.append("Years (birthdays, the current year) are easy to guess.")
    if len(password) < 12:
        tips.append("Use at least 12 characters. Length matters more than symbols.")
    if score < 3:
        tips.append("Try a passphrase of random words: passcheck generate --words 8")
    return tips


def check(password):
    """Analyse a password and return a Result."""
    if not password:
        return Result(0, 0, 0.0, 0, LABELS[0], "instantly", [], ["Password is empty."])

    pool = pool_size(password)
    char_bits = math.log2(pool)
    bits, chosen = _cheapest_cover(password, find_all(password), char_bits)

    score = sum(bits >= t for t in THRESHOLDS)
    # Average case: an attacker finds it halfway through the search.
    seconds = (2 ** bits) / 2 / GUESSES_PER_SECOND
    return Result(
        password_length=len(password),
        pool_size=pool,
        bits=bits,
        score=score,
        label=LABELS[score],
        crack_time=human_time(seconds),
        patterns=chosen,
        feedback=_feedback(password, chosen, score),
    )
