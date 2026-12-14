"""Check a password against known data breaches without sending it anywhere.

Uses the Have I Been Pwned "Pwned Passwords" range API with k-anonymity:

1. Hash the password with SHA-1 locally.
2. Send only the first 5 hex characters of the hash.
3. The server returns every leaked hash starting with those 5 characters
   (hundreds of them), and we look for ours locally.

The full password and full hash never leave your computer.
"""

import hashlib
import urllib.error
import urllib.request

API_URL = "https://api.pwnedpasswords.com/range/"


class BreachCheckError(Exception):
    pass


def split_hash(password):
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def count_in_response(body, suffix):
    """Find our hash suffix in the API's 'SUFFIX:COUNT' lines."""
    for line in body.splitlines():
        found, _, count = line.strip().partition(":")
        if found == suffix:
            return int(count)
    return 0


def times_breached(password, timeout=10):
    """How many times this password appears in known breaches (0 = not found)."""
    prefix, suffix = split_hash(password)
    request = urllib.request.Request(
        API_URL + prefix,
        headers={"User-Agent": "passcheck-cli", "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError) as err:
        raise BreachCheckError(f"could not reach the breach database: {err}") from err
    return count_in_response(body, suffix)
