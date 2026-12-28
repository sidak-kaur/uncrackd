"""Password Strength Checker.

Estimates how hard a password is to guess. Predictable parts (common words,
sequences, repeats, years) add very little strength, however long they are.

Everything runs locally: passwords are never displayed, stored or sent anywhere.
"""

import math
import re
from dataclasses import dataclass
from getpass import getpass
from pathlib import Path

MIN_LENGTH = 8
RECOMMENDED_LENGTH = 12

# Minimum estimated bits of strength for each rating, highest first.
RATINGS = [(90, "VERY STRONG"), (65, "STRONG"), (40, "MODERATE"), (0, "WEAK")]

# Cautious guess at how many caseless letters (Hindi, Chinese...) are likely.
OTHER_LETTERS_POOL = 50

# Common words, names and passwords, one per line, most common first.
WORDS_FILE = Path(__file__).with_name("words.txt")

# The most common password ingredients. These add almost no strength at all.
COMMON_WORDS = {
    "123", "abc123", "access", "admin", "baseball", "batman", "charlie",
    "computer", "dragon", "flower", "football", "freedom", "hello", "iloveyou",
    "letmein", "login", "master", "michael", "monkey", "passw", "password",
    "pokemon", "princess", "secret", "shadow", "summer", "sunshine",
    "superman", "trustno1", "welcome", "whatever", "winter",
}

SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz", "01234567890",
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    # Shifted number row, then diagonal and zigzag keyboard patterns.
    "!@#$%^&*()",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm", "!qaz@wsx#edc$rfv%tgb^yhn&ujm",
    "qazwsxedcrfvtgbyhnujm",
    "1q2w3e4r5t6y7u8i9o0p", "q1w2e3r4t5y6u7i8o9p0",
]
SEQUENCE_LENGTH = 4

# Common character swaps, so "P@ssw0rd" is recognised as "password".
# "1" can stand for "i" or "l", so there is one table for each.
LEET_TABLES = [
    str.maketrans("@4301$5!7", "aaeoissit"),
    str.maketrans("@4301$5!7", "aaeolssit"),
]

# A year, with the day and month too when they are next to it (either order).
_YEAR = r"(?:19|20)\d\d"
_DAY_MONTH = r"(?:[12]\d|3[01]|0?[1-9])[-/. ]?(?:[12]\d|3[01]|0?[1-9])"
DATE = re.compile(
    rf"{_DAY_MONTH}[-/. ]?{_YEAR}|{_YEAR}[-/. ]?{_DAY_MONTH}|{_YEAR}"
)
# One or two characters repeated 3+ times, or a longer chunk repeated 2+ times.
REPEAT = re.compile(r"(.{1,2}?)\1{2,}|(.{3,20}?)\2+", re.DOTALL)


def load_words():
    """Return {word: estimated bits}. Rarer words take more guesses."""
    try:
        words = WORDS_FILE.read_text(encoding="utf-8").split()
    except FileNotFoundError:
        raise SystemExit(f"Missing word list: put words.txt next to {__file__}")
    return {word: math.log2(rank + 1) for rank, word in enumerate(words, start=1)}


WORD_BITS = load_words()
LONGEST_WORD = max(map(len, WORD_BITS))


@dataclass
class Result:
    length: int
    characters: dict  # character type -> whether it is present
    bits: float
    rating: str
    suggestions: list


def to_lower(password):
    # Lowercase one character at a time so that indexes always line up.
    return "".join(c.lower() if len(c.lower()) == 1 else c for c in password)


def find_predictable_parts(password):
    """Return (indexes that add no real strength, advice about them)."""
    lower = to_lower(password)
    ignored = set()
    advice = []

    def record(spans, message):
        # Each span is (first ignored index, end index).
        if spans:
            advice.append(message)
            for start, end in spans:
                ignored.update(range(start, end))

    # In each match the first character still counts; the rest is guessable.
    record(
        [
            (match.start() + 1, match.end())
            for text in (lower, *(lower.translate(table) for table in LEET_TABLES))
            for word in COMMON_WORDS
            for spelling in (word, word[::-1])
            for match in re.finditer(re.escape(spelling), text)
        ],
        "Avoid common passwords and words, even reversed or with swaps like '@' for 'a'.",
    )

    runs = [run for seq in SEQUENCES for run in (seq, seq[::-1])]
    record(
        [
            (i + 1, i + SEQUENCE_LENGTH)
            for i in range(len(lower) - SEQUENCE_LENGTH + 1)
            if any(lower[i:i + SEQUENCE_LENGTH] in run for run in runs)
        ],
        "Avoid sequences like '1234', 'abcd' or 'qwerty'.",
    )

    record(
        [
            (match.start() + len(match[1] or match[2]), match.end())
            for match in REPEAT.finditer(lower)
        ],
        "Avoid repeated characters or chunks like 'aaa' or 'xyzxyz'.",
    )

    record(
        [(match.start() + 1, match.end()) for match in DATE.finditer(lower)],
        "Avoid years and dates, which are easy to guess.",
    )

    # Once one word separator is known, the same one again adds nothing.
    for separator in " -_.":
        places = [i for i, c in enumerate(lower) if c == separator]
        ignored.update(places[1:])

    return ignored, advice


def estimate_bits(password, ignored, bits_per_character):
    """Return (bits, whether any listed words were found).

    Finds the cheapest way to build the password from single characters and
    listed words, because that is how an attacker would try to guess it.
    """
    lower = to_lower(password)
    swapped = [lower.translate(table) for table in LEET_TABLES]

    # best[i] is (bits, words used) for the first i characters.
    best = [(0.0, 0)]
    for end in range(1, len(password) + 1):
        bits, words = best[end - 1]
        if end - 1 not in ignored:
            bits += bits_per_character
        options = [(bits, words)]

        for start in range(max(0, end - LONGEST_WORD), end - 2):
            # Three letters often match by chance, so they must stand alone.
            if end - start == 3 and (
                lower[start - 1:start].isalpha() or lower[end:end + 1].isalpha()
            ):
                continue
            plain = lower[start:end]
            capitals = 0 if password[start:end] == plain else 1
            # Capitals, swaps and reversing each add one bit: used or not.
            spellings = [(plain, 0), (plain[::-1], 1)]
            spellings += [(text[start:end], 1) for text in swapped]
            for spelling, disguise in spellings:
                if spelling in WORD_BITS:
                    bits, words = best[start]
                    bits += WORD_BITS[spelling] + capitals + disguise
                    options.append((bits, words + 1))
        best.append(min(options))

    bits, words = best[-1]
    return bits, words > 0


def check_password(password):
    """Analyse a password and return a Result."""
    characters = {
        "Lowercase letters": any(c.islower() for c in password),
        "Uppercase letters": any(c.isupper() for c in password),
        "Numbers": any(c.isdigit() for c in password),
        "Special characters": any(not c.isalnum() for c in password),
    }
    pool = sum(
        size for size, present in zip((26, 26, 10, 33), characters.values())
        if present
    )
    # Letters with no upper or lower case, such as Chinese, Hindi or Arabic.
    if any(c.isalpha() and not c.islower() and not c.isupper() for c in password):
        pool += OTHER_LETTERS_POOL

    ignored, suggestions = find_predictable_parts(password)
    bits, has_words = estimate_bits(password, ignored, math.log2(max(pool, 2)))

    if len(password) < MIN_LENGTH:
        rating = "WEAK"
    else:
        rating = next(name for minimum, name in RATINGS if bits >= minimum)

    if len(password) < RECOMMENDED_LENGTH:
        suggestions.insert(
            0,
            f"Use at least {RECOMMENDED_LENGTH} characters. "
            "Five or more unrelated words work well.",
        )
    if rating in ("WEAK", "MODERATE"):
        if has_words:
            suggestions.append(
                "Names and everyday words are easy to guess. Use five or more "
                "unrelated ones, or mix in random characters."
            )
        missing = [name.lower() for name, found in characters.items() if not found]
        if missing:
            suggestions.append(f"Make it longer, or add {', '.join(missing)}.")
        elif not suggestions:
            suggestions.append("Make it longer.")

    return Result(len(password), characters, bits, rating, suggestions)


def print_report(result):
    filled = min(20, round(result.bits / RATINGS[0][0] * 20))
    if result.rating == "WEAK":
        filled = min(filled, 8)  # Keep short passwords' bars in the weak range.

    print("\n--- Password Analysis ---")
    print(f"{'Length':<20}{result.length}")
    for name, present in result.characters.items():
        print(f"{name:<20}{'Yes' if present else 'No'}")

    print("\n--- Password Strength ---")
    print(f"[{'#' * filled}{'-' * (20 - filled)}] {result.rating}")
    print(f"Estimated strength: about {result.bits:.0f} bits")

    print("\n--- Improvement Suggestions ---")
    for suggestion in result.suggestions:
        print(f"- {suggestion}")
    if not result.suggestions:
        print("No obvious weaknesses found. Use it for one account only.")


def main():
    print("================================")
    print("   PASSWORD STRENGTH CHECKER")
    print("================================")
    print("Your typing is hidden. Press Enter on an empty line to quit.")

    try:
        while password := getpass("\nEnter a password: "):
            print_report(check_password(password))
    except (KeyboardInterrupt, EOFError):
        print()

    print("\nThank you for using Password Strength Checker!")


if __name__ == "__main__":
    main()
