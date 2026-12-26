# Fortify walkthrough

Each module explained in simple terms, in the order it was built, with a suggested commit.
Read a section with its file open beside it.

The commits are in build order, but `fortify/__init__.py` joins every module together. The app and
its tests therefore only run once commit 5 is in place.

Start once with `git init`.

---

## Module 1: Password analysis

**Files:** `core/wordlist.py`, `core/characters.py`, `core/patterns.py`, `core/analyzer.py`, `core/recommendations.py`

**Entropy** measures how many guesses are needed, in bits. Each extra bit doubles the guesses.

    entropy = length x log2(pool size)

The pool is how many characters could be in each position: 26 for lowercase only, 95 if all four
types are used. `abcdefgh` gives 8 x log2(26) = 37.6 bits. The formula assumes random characters,
which is why `Password123!` scores high on entropy but is easy to guess.

**Pattern detectors** each look for one habit:

- *Keyboard walks:* is any run of 4 or more characters part of a keyboard row, column or zigzag,
  forwards or backwards?
- *Sequences:* the same check against the alphabet and the digits.
- *Repeats:* a regular expression with a back-reference. `(.)\1{2,}` means "a character, then the
  same character at least twice more".
- *Dates:* find groups of digits, then ask Python's `date` whether they form a real date.
- *Dictionary:* is any part of the password in the common password list?
- *Leetspeak:* swap symbols back to letters, then repeat the dictionary check.

**zxcvbn** estimates how many guesses a smart attacker needs, and scores that from 0 to 4.

**Be ready to explain:** why does the report give positions, not the matching text? Because the
answer should never contain the password.

```bash
git add .gitignore requirements.txt requirements-dev.txt pytest.ini fortify/core/__init__.py \
  fortify/core/wordlist.py fortify/core/characters.py fortify/core/patterns.py \
  fortify/core/analyzer.py fortify/core/recommendations.py fortify/core/policy.py \
  fortify/data tests/test_analyzer.py
git commit -m "Add password analysis with entropy, pattern detection and zxcvbn"
```

---

## Module 2: Attack simulation

**File:** `core/attacks.py`

**Time estimates** are simply `guesses / guesses per second`. There are two guess counts:

- *Every combination:* pool size to the power of the length, halved because on average the
  answer turns up halfway through.
- *Likely guesses first:* zxcvbn's estimate.

**The simulation** imagines that an attacker stole a salted SHA-256 hash. `run_attack` hashes each
guess with the same salt and compares the results.

- *Dictionary attack:* tries each of the 1,601,991 words as written.
- *Rule-based attack:* changes each word the way people do, in three groups. The more guesses a group
  makes per word, the fewer words it uses.

| Group | Example | Words used |
|---|---|---|
| Simple changes | `dragon` to `Dragon`, `DRAGON`, `dr@g0n` | Top 100,000 |
| Popular endings, with or without a capital | `Dragon321&`, `dragon@2025`, `Dragon1999` | Top 10,000 |
| Swapped symbols and popular endings | `P@ssw0rd321&` | Top 1,000 |
| Wide endings: every number up to 999 | `Password47#`, `dragon$908` | Top 1,000 |

The plain dictionary still tries **every** word on the list, so an exact match anywhere is found
quickly. The rules make many guesses per word, so they run on the most common words only.

Endings are **built from parts**. `popular_endings` joins 13 numbers and 3 recent years with all 32
keyboard symbols, in both orders, and adds older years: about 1,100 endings. `wide_endings` adds
about 12,000 more. A full attack makes about 54 million guesses.

**When a password survives,** `survivor_warning` checks it with the pattern detectors from module 1. If
it is made of predictable parts, the page says so. Surviving a small attack is not proof of strength.

**Limits:** each attack stops after 100 million guesses or 60 seconds. Starting a new attack also stops
the old one, so changing the password does not leave old attacks using up the processor.

**Be ready to explain:** why not use every rule on every word? With 1.6 million words and about 13,000 endings,
that would take days. Attackers spend their time where it pays off, and people mostly change
very common words. `password321&` shows this: `password` is the second
word on the list, so more words did not help. It was missed until the rules tried `&`.

**Be ready to explain:** why can this not attack real accounts? The functions accept only a
password string, and guesses are compared in memory. Nothing connects to a login page.

```bash
git add fortify/core/attacks.py tests/test_attacks.py
git commit -m "Add limited dictionary and rule-based attack simulation"
```

---

## Module 3: Hashing demo

**File:** `core/hashing.py`

A **hash** is a one-way fingerprint. Sites store it instead of the password, then hash what you
type at login and compare.

A **salt** is random data added before hashing. Two people with the same password then get
different hashes, so one precomputed table cannot be used against everyone.

**SHA-256** is a good hash for checking files, but it is built to be fast. Attackers benefit from
that speed too. **bcrypt** is slow on purpose, and adding 1 to its cost doubles the work.
**Argon2id** is covered in module 9.

**Be ready to explain:** does the salt fix SHA-256? No. It stops precomputed tables, but an
attacker can still make billions of guesses per second against one hash.

```bash
git add fortify/core/hashing.py tests/test_hashing.py
git commit -m "Add timed comparison of salted SHA-256 and bcrypt"
```

---

## Module 4: Breach check

**File:** `core/breach.py`

1. Hash the password with SHA-1, which gives 40 characters.
2. Send only the first 5 to Have I Been Pwned.
3. It replies with the endings of every leaked hash that starts with those 5.
4. Compare the other 35 characters on your computer.

This is **k-anonymity**: your password is hidden among all the others that share those 5
characters. The `Add-Padding` header adds fake entries so the reply size reveals nothing either.

If the service cannot be reached, the result is an error, never "not breached".

**Be ready to explain:** SHA-1 is broken, so why use it? It is only a lookup key here, because
that is how the service's data is organised. Fortify stores nothing with it.

```bash
git add fortify/core/breach.py tests/test_breach.py
git commit -m "Add Have I Been Pwned check using k-anonymity"
```

---

## Module 5: Web app and security

**Files:** `run.py`, `config.py`, `security.py`, `routes.py`, `fortify/__init__.py`

| Protection | What it stops |
|---|---|
| POST with a JSON body | Passwords ending up in browser history and server logs |
| CSRF token | Another website making your browser send requests to Fortify |
| Rate limits | Someone overloading the app, especially with slow bcrypt requests |
| Length limits | Huge inputs using up time and memory |
| Content Security Policy | Injected scripts running in the page |
| `X-Frame-Options` | The page being hidden inside another site (clickjacking) |
| `Cache-Control: no-store` | The browser saving answers to disk |
| Trusted hosts | A malicious site pointing its own name at your computer (DNS rebinding) |
| Debug off | Error pages that reveal code and let people run commands |

`create_app()` is an **application factory**. It builds a fresh app each time it is called, so
tests can use their own settings.

**Be ready to explain:** how does CSRF protection work? The page contains a secret token that must
come back with each request. Another site cannot read it, so its forged requests are refused.

```bash
git add run.py .env.example fortify/__init__.py fortify/config.py fortify/security.py \
  fortify/routes.py tests/test_app.py
git commit -m "Add Flask app with CSRF, rate limits and security headers"
```

---

## Module 6: Dashboard

**Files:** `templates/index.html`, `static/css/style.css`, `static/js/app.js`

- **Live feedback:** the script waits for a 250 ms pause in typing before asking the server. This
  is called debouncing.
- **Late answers:** each edit raises a version number, and answers to older versions are ignored.
- **Safe display:** text is added with `textContent`, not `innerHTML`, so a password such as
  `<script>` is shown as text and never runs.
- **No form element:** if the script failed to load, a form could put the password in the URL.
- **Breach check on click only:** nothing goes to an outside service while you type.
- **Icon:** `favicon.svg` may contain a long `c2pa` block. That is a content credential, added when
  the file was saved, that records that Claude provided it. The app does not use it.

```bash
git add fortify/templates fortify/static
git commit -m "Add dashboard with live feedback and strength meter"
```

---

## Module 7: Passphrase generator

**Files:** `core/passphrase.py`, `data/eff_large_wordlist.txt`

It picks words at random from a published list of 7,776. Each word is worth log2(7776) = 12.9 bits,
so 6 words give 77.5 bits.

- **`secrets`, not `random`:** Python's `random` module is predictable. `secrets` uses the
  operating system's secure randomness, which is meant for passwords and keys.
- **4 to 7 words:** seven of the longest words, with hyphens, a digit and a symbol, still fit in
  bcrypt's 72 bytes.
- **Test it above:** puts the passphrase in the password box, as if you had typed it.

**The options change the strength, and not always upwards:**

| Option | Effect on six words |
|---|---|
| Letters in each word | Weaker, because fewer words qualify. Four letters leaves 467 words, so 53.2 bits |
| Capital letters | No change. Every word gets one, so there is nothing to guess |
| A number | 5.9 bits stronger: 10 digits x 6 places to put it |
| A special symbol | 5.6 bits stronger: 8 symbols x 6 places to put it |
| One extra word | 12.9 bits stronger, more than the number and symbol together |

**Be ready to explain:** why offer capitals if they add nothing? Some websites still demand them. This
is the old-style rule from module 10: it changes how a password looks more than how strong it is.

**Be ready to explain:** the word list is public, so why is this safe? The strength comes from the
number of possible combinations, 7776^6 for six words, not from hiding the list. That is also why
you should not swap in words you like: your choices are not random.

**Also be ready to explain:** why does testing the passphrase show more bits than the generator did?
The analyzer only sees the text, so it has to guess how it was made. The generator knows exactly how
many equal choices there were, so its figure is the right one.

The code that connects it to the page is in files you may have committed already, so add those again.

```bash
git add fortify/core/passphrase.py fortify/core/wordlist.py fortify/core/recommendations.py \
  fortify/data fortify/routes.py fortify/security.py fortify/templates fortify/static \
  tests/test_passphrase.py tests/test_app.py
git commit -m "Add secure passphrase generator"
```

---

## Module 8: Automatic tests on GitHub

**File:** `.github/workflows/tests.yml`

This is **continuous integration**. After every push or pull request, GitHub starts a fresh Linux
computer, installs the requirements and runs the tests. A red cross on a commit means something broke.

- **Two Python versions:** 3.10 is the oldest Fortify supports, and 3.14 is the one on your Mac.
- **Read-only access:** `permissions: contents: read` means the job cannot change your repository.
- **No outside calls:** the breach tests use fake replies, so they never contact the real service.

**Be ready to explain:** why run tests there if they pass on your computer? It proves the project
works from a clean install, not only on a machine that is already set up.

```bash
git add .github
git commit -m "Run tests automatically with GitHub Actions"
```

---

## Module 9: Argon2id in the hashing demo

**File:** `core/hashing.py`

**Argon2id** is OWASP's first choice for storing passwords. It suggests bcrypt for older systems where
Argon2id is not available.

bcrypt costs an attacker time. Argon2id costs **time and memory**: Fortify uses one of OWASP's
recommended settings, 19 MiB per hash with 2 passes. A GPU can run thousands of small calculations at
once, but it does not have the memory to give 19 MiB to each of them.

**Be ready to explain:** Argon2id is faster than bcrypt in the demo, so why is it better? The timing
is for one hash on your processor. An attacker runs huge numbers at once on a GPU, and that is where
the memory cost hurts.

```bash
git add requirements.txt fortify/core/hashing.py tests/test_hashing.py
git commit -m "Add Argon2id to the hashing comparison"
```

---

## Module 10: Password policy comparison

**File:** `core/policy.py`

| Password | Old complexity rules | Current NIST rules |
|---|---|---|
| `Password1!` | Accepted | Rejected: too short |
| `walnut-orbit-canyon-velvet` | Rejected: no capital or digit | Accepted |

Old rules ask for character types. People meet them in predictable ways: a capital at the start, and
a digit and symbol at the end. Those are exactly the changes in the rule-based attack.

NIST SP 800-63B-4 says sites must not impose such rules. It asks for at least 15 characters when the
password is the only factor, and a check against a list of common and breached passwords.

**Be ready to explain:** why does `Password1!` pass the common password check? NIST says to compare
the whole password, not the words inside it. The length rule is what rejects it here.

```bash
git add fortify/core/policy.py fortify/core/analyzer.py tests/test_policy.py
git commit -m "Compare old password rules with current NIST guidance"
```

---

## Module 11: Login defence simulator

**File:** `core/defence.py`

The attack simulation is the attacker's side. This is the defender's. It imagines someone guessing a
password at a live login page, and shows how defences change the time to break in.

- **How many guesses are needed** comes from zxcvbn, the same smart estimate used elsewhere.
- **No protection** assumes a login that answers about 100 guesses a second.
- **A rate limit** of, say, 10 a minute drops the attacker to that speed.
- **A lockout** of 5 tries then 15 minutes adds a 15-minute wait after every 5 wrong guesses. Over a long
  attack that is about 480 guesses a day.
- **Two-factor authentication** means a correct password guess is not enough to get in.

The rate limit sets the gap between guesses, and each lock adds its waiting time on top.

**Be ready to explain:** why does a lockout not save `password`? It is about the third guess an attacker
tries, and the account locks only after five wrong ones. Only two-factor stops a correct guess, and
phishing can still steal some kinds of code. Strong passwords and strong defences are both needed.

```bash
git add fortify/core/defence.py fortify/routes.py fortify/security.py fortify/templates fortify/static \
  tests/test_defence.py tests/test_app.py
git commit -m "Add login defence simulator"
```

---

## Module 12: Threat model

**File:** `docs/THREAT_MODEL.md`

A threat model states plainly what a tool defends against, what it does not, and what you are
trusting. Fortify's says it is a learning tool: it judges passwords and shows how attacks and
defences work, but it does not prove a password is safe, stop phishing or malware, or protect a
reused password, and it is not ready for the public internet.

The page shows a short version. The file has the full version.

**Be ready to explain:** why write down what the tool cannot do? It sets honest expectations, and in
security, knowing the limits of a defence is as important as the defence itself.

```bash
git add docs/THREAT_MODEL.md fortify/templates/index.html
git commit -m "Add threat model"
git add README.md STATUS.md docs/WALKTHROUGH.md
git commit -m "Update README, walkthrough and project status"
```

---

## Module 13: The two scores

**Files:** `core/rarity.py`, `core/analyzer.py`

### How zxcvbn gets its score

1. **Find pieces.** It looks for known words, names, keyboard patterns, repeats, sequences and dates.
2. **Count guesses for each piece.** A word costs its place on zxcvbn's list, so the 500th word takes 500
   guesses. Capitals and symbol swaps multiply that. Unrecognised characters cost 10 guesses each.
3. **Pick the cheapest split.** Pieces can overlap, so it chooses the split with the fewest guesses.
4. **Combine them.** It multiplies the guesses, multiplies again for the possible orders of the pieces,
   and adds 10,000 for each extra piece (10,000, then 10,000 squared, and so on).
5. **Turn guesses into a score.**

| Score | Guesses needed |
|---|---|
| 0 | Under 1,000 |
| 1 | 1,000 to 1 million |
| 2 | 1 million to 100 million |
| 3 | 100 million to 10 billion |
| 4 | Over 10 billion |

Example: `Dragon2015` is a word (50 guesses) and a year (50 guesses). There are 2 possible orders, so
50 x 50 x 2 + 10,000 = 15,000 guesses. That scores 1.

### How the Fortify score works

It uses the same idea, but with Fortify's 1,601,991 words.

1. Look for the whole password on the list. Its place is its number of guesses.
2. Otherwise, find the cheapest way to build it from listed words, patterns and single characters.
3. Multiply the guesses together.
4. Give one point for every 100 times more guesses: 100 guesses is 1 point, 10,000 is 2, and 10^20 is 10.

| Piece | Guesses |
|---|---|
| Listed word | Its place on the list, but at least 100 when joined to something else |
| Passphrase word that is not on the list | 7,776, the size of the EFF list |
| Capital first letter, all capitals, or symbol swaps | Times 2 for each |
| Year, sequence, keyboard walk, full date | 100, 1,000, 10,000 and 100,000 |
| Repeat | One copy, times the number of copies |
| Single character | 10 for a digit, 26 or 52 for a letter, 33 for a symbol |

Example: `Dragon2015` is a listed word (100) and a year (100), with a capital that is covered by the
100 minimum. 100 x 100 = 10,000 guesses, which is 2 points.

The cheapest split is found by **dynamic programming**: work out the cheapest way to build the first
character, then the first two, and so on, reusing each earlier answer.

**Be ready to explain:** why can the scores disagree? They know different things.
`correcthorsebatterystaple` gets 4 out of 4 from zxcvbn, which sees four separate words. Fortify gives it
2 out of 10, because the whole phrase is on its list. For random text it is the other way round:
zxcvbn allows only 10 guesses per character, so it is more cautious.

**Be ready to explain:** why count in powers of ten? The numbers get huge. Adding powers is the same
as multiplying guesses, and each point then means the same thing: 100 times harder.

```bash
git add fortify tests README.md STATUS.md docs/WALKTHROUGH.md
git commit -m "Add Fortify score, explain both scores and list sample passwords"
```
