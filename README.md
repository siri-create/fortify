# Fortify: Password Security Analyzer and Attack Simulator

Fortify is a small Flask web app that shows how a password would be attacked and how to
make it stronger. It is a learning project and runs only on your own computer.

## What it does

| Feature | What you see |
|---|---|
| Password analysis | Entropy, keyboard walks, sequences, repeats, dates, leetspeak, common words, and a zxcvbn score from 0 to 4 |
| Fortify score | A second meter, from 0 to 10, for how rare the password is compared with the 1,601,991-word list |
| Score explanations | The pieces and guess counts behind both scores, for the password you typed |
| Attack simulation | A dictionary attack and a rule-based attack with a 1,601,991-word list, plus cracking time estimates |
| Hashing demo | Salted SHA-256 (too fast for passwords) against bcrypt and Argon2id, all timed |
| Login defence simulator | How lockouts, rate limits and two-factor authentication change the time to break in at a login |
| Policy comparison | Whether old complexity rules and current NIST rules would accept the password |
| Breach check | Whether the password is in Have I Been Pwned, sending only 5 characters of its hash |
| Passphrase generator | 4 to 7 random words, with a choice of word length, capitals, a number and a symbol, and the entropy shown |
| Dashboard | Feedback as you type, a strength meter, and specific advice |

## Setup

You need **Python 3.10 or newer**. Check with `python3 --version`. The Python that comes with
Apple's developer tools can be older than this. If yours is, install a current one from
[python.org](https://www.python.org/downloads/).

In a terminal, from this folder:

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python run.py
```

Open <http://127.0.0.1:5050>. Press Ctrl+C in the terminal to stop.

If this folder is on a Desktop that syncs with iCloud, keep the environment somewhere else, or `pip`
and `python` can hang while files download: use `~/fortify-venv` in place of `.venv` above.

### Sample passwords to try

Type these to see how Fortify reacts. They are public, so never use them for a real account.

| Password | zxcvbn (0 to 4) | Fortify (0 to 10) | Attack simulation | What it shows |
|---|---|---|---|---|
| `password` | 0 | 0 | Cracked on guess 2 | The second most common password on the list |
| `P@ssw0rd` | 0 | 0 | Cracked | Swapping letters for symbols barely helps |
| `Password123$` | 1 | 2 | Cracked | Has all four character types, but follows a common pattern |
| `Dragon2015` | 1 | 2 | Cracked | A common word and a year |
| `31/12/1999` | 1 | 2 | Survives | Not on the list, but still only a date |
| `correcthorsebatterystaple` | 4 | 2 | Cracked | A famous example, so it is on the list although zxcvbn rates it as strong |
| `xk7Q!m2z` | 2 | 6 | Survives | Random, but short |
| `vK9#qLz2!mXw7&Rt` | 4 | 10 | Survives | 16 random characters |
| `water-dragon-senorita-explain-animator-undusted` | 4 | 10 | Survives | A random six-word passphrase |

"Survives" only means that this small attack did not find it.

To run the tests:

```bash
python -m pytest
```

### Changing the wordlist

Edit or replace `fortify/data/common_passwords.txt`: one password per line, most common first. The
dictionary attack tries every line. The limits at the top of `fortify/core/attacks.py` set how many of
the most common words each type of rule uses. One test expects exactly 1,601,991 words, so update
`test_wordlist_is_clean` to match.

### Tests on GitHub

Once this project is in a GitHub repository, `.github/workflows/tests.yml` runs the tests after
every push and pull request, on Python 3.10 and 3.14. Results appear in the repository's
**Actions** tab.

### Optional settings

Set these as environment variables, for example `FORTIFY_PORT=5051 python run.py`.

| Variable | Default | Purpose |
|---|---|---|
| `FORTIFY_PORT` | `5050` | Port to run on |
| `FORTIFY_SECRET_KEY` | random at each start | Signs the session cookie |
| `FORTIFY_DEBUG` | off | Flask debug mode, for development only |
| `FORTIFY_HTTPS` | off | Marks the cookie as HTTPS-only |

## Folder structure

```
Fortify/
├── run.py                     starts the app
├── fortify/
│   ├── __init__.py            builds the Flask app and handles errors
│   ├── config.py              settings
│   ├── security.py            CSRF, rate limits, headers, input checks
│   ├── routes.py              web addresses
│   ├── core/                  the analysis code, with no Flask in it
│   │   ├── analyzer.py        entropy, zxcvbn and the full report
│   │   ├── patterns.py        pattern detectors
│   │   ├── rarity.py          Fortify score out of 10
│   │   ├── recommendations.py advice
│   │   ├── passphrase.py      passphrase generator
│   │   ├── wordlist.py        loads the word lists
│   │   ├── attacks.py         time estimates and attack simulation
│   │   ├── characters.py      character types and pool size
│   │   ├── policy.py          old complexity rules against NIST rules
│   │   ├── defence.py         login defence simulator
│   │   ├── hashing.py         SHA-256, bcrypt and Argon2id
│   │   └── breach.py          Have I Been Pwned check
│   ├── data/                  common passwords and passphrase words
│   ├── static/                CSS, JavaScript, icon
│   └── templates/index.html
├── tests/
├── .github/workflows/tests.yml  runs the tests on GitHub
├── docs/
│   ├── WALKTHROUGH.md         each module explained, with commit messages
│   └── THREAT_MODEL.md        what Fortify protects against, and what it does not
└── STATUS.md                  what is done and what is left
```

## Assumed guesses per second

| Attacker | Guesses per second | Where the number comes from |
|---|---|---|
| Login page with some limiting | 10 | Assumption |
| Stolen bcrypt hash, cost 12, one GPU | about 1,437 | [hashcat benchmark of an RTX 4090][bench]: 184,000 at cost 5, divided by 2^7 |
| Stolen SHA-256 hash, one GPU | 21,975,500,000 | [The same benchmark][bench] |

Times are averages, so brute force is assumed to succeed halfway through.

## Security measures

- **Passwords are never logged, stored or put in URLs.** They travel in the body of POST requests.
  Answers contain positions and counts, not the password you entered. The hashing demo does return hashes of
  it, which are shown once and not saved.
- **CSRF protection** on every POST request.
- **Rate limits** per minute: 120 for analysis, 6 for attacks, 10 for hashing, 10 for
  breach checks, 30 for passphrases, 60 for the defence simulator. A new attack stops the one before it.
- **Input limits:** 72 bytes per password (the most bcrypt reads) and 4 KB per request.
- **Security headers,** including a Content Security Policy that blocks inline scripts.
- **Debug mode is off** unless you turn it on.
- **Local only:** the app listens on `127.0.0.1` and refuses requests for other host names.
- **No real targets:** no code accepts a username, account or website to attack.

## Limitations

- **Strength scores are estimates.** A "Strong" result is not a guarantee.
- **Entropy assumes random characters.** People do not choose randomly, so the figure is usually
  far too high for a password someone made up.
- **zxcvbn is cautious the other way.** It allows only 10 possibilities for each character it does
  not recognise, so it underestimates truly random passwords. It knows mostly English words.
- **The Fortify score measures rarity, not safety.** It is Fortify's own formula and has not been tested
  against real cracking tools. It knows only its own word lists and patterns, so it overrates
  words from other languages, names and personal details that are not on the list.
- **Generated passphrases are overrated by the analyzer.** zxcvbn does not know which list the words
  came from, so it shows more bits than the generator does. The generator's figure is the right one.
- **The wordlist is small by attackers' standards.** It has 1,601,991 words, and a full attack makes
  about 54 million guesses. Real attackers use millions or billions of words, so "Not cracked"
  does not mean safe.
- **Keyboard checks assume a US QWERTY layout.** Six-digit numbers can be mistaken for dates.
- **Attacker speeds are for one GPU.** Someone with more hardware is proportionally faster.
- **The breach check needs internet access,** and only covers leaks that Have I Been Pwned holds.
- **The defence simulator is a model, not a real defence.** It estimates times from assumed attacker
  speeds. It does not harden an actual login.
- **The policy check covers the main rules only.** NIST has more, such as rate limiting and checking
  breached passwords.
- **Copied passphrases stay on your clipboard** until you copy something else.
- **Python cannot reliably wipe memory,** so a password stays in memory for a short time after use.
- **This is not ready for the public internet.** It uses Flask's development server and keeps rate
  limits in memory. A public version needs HTTPS and a production server.

## Sources

- [OWASP Password Storage Cheat Sheet][owasp]
- `docs/THREAT_MODEL.md`: what Fortify protects against, and what it does not
- [NIST SP 800-63B-4, password requirements](https://pages.nist.gov/800-63-4/sp800-63b/authenticators)
- [Have I Been Pwned API](https://haveibeenpwned.com/API/v3)
- [hashcat RTX 4090 benchmark][bench]
- Passphrase words: [EFF large wordlist](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases)
  by the Electronic Frontier Foundation ([Creative Commons Attribution](https://www.eff.org/copyright)).
- The common password list comes from [SecLists](https://github.com/danielmiessler/SecLists) (MIT licence),
  using Mark Burnett's 10 million password collection, with most crude words removed.

[bench]: https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd
[owasp]: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
