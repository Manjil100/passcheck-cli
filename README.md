# passcheck

A command-line tool that checks how strong a password **really** is, and
generates better ones. Written in plain Python with no third-party packages.

Most "strength meters" only count character types, so `P@ssw0rd!` looks
strong. passcheck looks for the patterns attackers actually try first:
common passwords, dictionary words (even with `@` for `a`), keyboard runs
like `qwerty`, sequences like `1234`, repeated characters and years.

## Example

![passcheck running in a terminal](docs/demo.png)

```text
$ passcheck check
Password (hidden): ********
Strength:   [####----------------] Very weak (0/4)
Length:     11 characters
Entropy:    ~24 bits
Crack time: instantly (offline attack, 10 billion guesses/s)
Weak spots: word, year
Tips:
  - Contains a dictionary word. Swapping letters for symbols (a -> @) doesn't fool attackers.
  - Years (birthdays, the current year) are easy to guess.
  - Use at least 12 characters. Length matters more than symbols.
  - Try a passphrase of random words: passcheck generate --words 8
```

(That was `Summer2024!`: 11 characters with upper, lower, digit and symbol,
yet it falls instantly because it's a word plus a year.)

```text
$ passcheck generate --words 8
motor-alien-circus-arena-citrus-forest-carpet-goblet
  ~64 bits of randomness
```

## Install and run

Needs Python 3.10 or newer.

```bash
git clone <this repo>
cd passcheck-cli
pip install .            # gives you the `passcheck` command
# or run without installing:
python -m passcheck check
```

## Usage

| Command | What it does |
| --- | --- |
| `passcheck check` | Asks for a password (hidden) and prints a report |
| `passcheck check --breach` | Also checks Have I Been Pwned (see below) |
| `passcheck check --json` | Machine-readable output |
| `echo "$PW" \| passcheck check --min-score 3` | Exits with code 1 if weaker than "Strong", for scripts |
| `passcheck generate` | 16-character random password |
| `passcheck generate --length 24 --no-symbols` | Letters and digits only |
| `passcheck generate --words 8 --capitalise` | Passphrase of 8 random words |

Passing the password as an argument works but prints a warning, because it
ends up in your shell history.

## How it works

1. **Character pool.** A random character is worth `log2(pool)` bits, where
   the pool is 26 for lowercase, +26 uppercase, +10 digits, +33 symbols.
2. **Pattern finders** (`passcheck/patterns.py`) mark parts of the password
   that are much cheaper to guess, each with its own bit cost. A dictionary
   word is worth about 9 bits however long it is.
3. **Dynamic programming** (`passcheck/strength.py`) picks the cheapest way
   to explain the whole password as random characters plus patterns. That
   total is the entropy estimate, and `2 ** bits / 2` is the average number
   of guesses needed.
4. **Score:** under 28 bits is 0 (very weak), then 40, 60 and 80 bits for
   scores 1 to 4. Crack time assumes an offline attack at 10 billion
   guesses per second, about what one modern GPU does against a fast hash.

### Breach check (k-anonymity)

`--breach` uses the [Have I Been Pwned](https://haveibeenpwned.com/Passwords)
range API without revealing the password:

1. The password is hashed with SHA-1 on your computer.
2. Only the first 5 hex characters of the hash are sent.
3. The API returns every leaked hash starting with those 5 characters, and
   passcheck looks for the rest of yours locally.

A password found in a breach is scored 0, whatever its entropy, because it
is already on attackers' lists. If the API can't be reached, the check is
skipped and the rest of the report still prints.

### Generator

Uses Python's `secrets` module (a cryptographically secure source), not
`random`. Random passwords always include every character type, shuffled.
Passphrases use a bundled 256-word list, so each word adds exactly 8 bits.

## Limitations

- The word lists are small (about 320 words and 110 common passwords), so
  passwords built from words outside them get a higher estimate than they
  deserve. Real tools like zxcvbn ship lists with tens of thousands of words.
- The checker estimates; the generator's number is exact. A passphrase the
  generator made scores higher in `check` than the bits it printed, because
  `check` doesn't know the words came from a 256-word list.

## Tests

```bash
python -m unittest discover -s tests -t .
```

The breach tests use a fake API reply, so they run offline.

## Project layout

```text
passcheck/
  patterns.py   pattern finders (words, keyboard, sequences, repeats, years)
  strength.py   entropy, score, crack time and tips
  generate.py   random passwords and passphrases
  breach.py     Have I Been Pwned k-anonymity check
  cli.py        command-line interface
  data/         bundled word lists
tests/          unit tests
```

## License

MIT
