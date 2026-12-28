# Password Strength Checker

**[Try it live](https://sidak-kaur.github.io/uncrackd/)**

| A strong password | A leaked password |
|---|---|
| ![A random password rated Very strong, with every ring of the green shield lit](screenshots/very-strong.jpg) | ![A common password marked Leaked, with a red shield and a warning not to use it](screenshots/leaked.jpg) |

A small project that estimates how hard a password is to guess. It comes in two versions that give the same ratings:

- **A webpage** with a dark cybersecurity look. An animated shield gets stronger as your password does.
- **A Python script** that runs in the terminal.

## What it does

| Feature | Webpage | Python script |
|---|---|---|
| Rates a password from Weak to Very strong | Yes | Yes |
| Gives tips to improve it | Yes | Yes |
| Checks if it has appeared in known data leaks | Yes | No |
| Generates a strong password | Yes | No |

## How to run it

**Webpage:** open `index.html` in a browser. Keep `words.js` in the same folder. The leak check needs an internet connection.

**Python script:** you need Python 3.8 or newer, and nothing else to install.

```
cd python
python password_checker.py
```

Your typing is hidden. Press Enter on an empty line to quit.

**Tests:**

```
cd python
python -m unittest
```

## How it works

### 1. Rating a password

The rating comes from an estimate in **bits**. Each extra bit doubles the number of guesses an attacker needs.

1. Look at which character types are used: lowercase (26), uppercase (26), numbers (10) and special characters (33). More types means more possibilities for each character. Each random character is worth `log2(possibilities)` bits.
2. Find the predictable parts: very common passwords, sequences like `1234` or `qwerty`, repeats like `aaa`, and dates. These count for very little.
3. Look for names and everyday words in a list of about 74,000, most common first. A common word is worth fewer bits than a rare one. Swaps like `@` for `a` are recognised too.
4. Add up the cheapest way to build the password, because that is how an attacker would guess it.

| Bits | Rating |
|---|---|
| Under 40, or fewer than 8 characters | Weak |
| 40 to 64 | Moderate |
| 65 to 89 | Strong |
| 90 or more | Very strong |

For example, `P@ssw0rd123!` uses all four character types but gets only about 18 bits, because it is a common password with simple swaps.

### 2. Checking for leaks without sharing the password

The page uses the free [Have I Been Pwned](https://haveibeenpwned.com/Passwords) service. It runs only when you press **Check for leaks**.

1. Your browser turns the password into a 40-character code called a SHA-1 hash. The same password always gives the same code.
2. It sends only the **first 5 characters** of the code.
3. The service replies with the rest of every leaked code that starts with those 5 characters.
4. Your browser looks for a match in that list.

The service never sees your password or its full code, and many passwords share the same first 5 characters. This idea is called **k-anonymity**.

### 3. Generating a password

The page picks 16 characters using the browser's secure random generator, `crypto.getRandomValues`. Ordinary `Math.random` can be predicted, so it isn't safe for passwords. Characters that look alike, such as `l`, `1` and `I`, are left out.

## Privacy

- Passwords are rated on your own device and are never saved.
- The leak check sends 5 characters of the hash, never the password.
- The webpage loads its fonts from Google Fonts. This doesn't involve your password.

## Limits

- The rating is an estimate, not a guarantee.
- "Not found in any known leak" doesn't prove that a password is safe.
- The word list is mostly English, with some common Indian names and words, so words from other languages may be missed.

## Files

| File | What it is |
|---|---|
| `index.html` | The webpage: layout, styles and code |
| `words.js` | The word list, for the webpage |
| `screenshots/` | The pictures in this README |
| `python/password_checker.py` | The Python script |
| `python/test_password_checker.py` | Tests for the script |
| `python/words.txt` | The word list, for the script |
| `python/words_LICENSE.txt` | Licence for the word list |

## Credits

- Word list: built from [zxcvbn-python](https://github.com/dwolfhub/zxcvbn-python) (MIT licence), plus some common Indian names and words.
- Leaked password data: [Have I Been Pwned](https://haveibeenpwned.com/).
