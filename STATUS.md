# Fortify status

Last updated: 26 December 2026

## Done

**Features**

- [x] Password analysis: entropy, keyboard walks, sequences, repeats, dates, leetspeak,
      common-password checks and the zxcvbn score
- [x] Fortify score: a second meter, out of 10, for how rare the password is, with the working shown
      for both scores
- [x] Attack simulation: brute-force estimates with stated guess rates, plus dictionary and
      rule-based attacks from a 1,601,991-word list, limited to 100 million guesses or 60 seconds each,
      with a warning when a password survives but is still predictable
- [x] Hashing demo: salted SHA-256 against bcrypt and Argon2id, all timed
- [x] Login defence simulator: lockouts, rate limits and two-factor authentication
- [x] Threat model: what Fortify protects against, and what it does not (`docs/THREAT_MODEL.md`)
- [x] Policy comparison: old complexity rules against current NIST rules
- [x] Breach check: Have I Been Pwned, sending only the first 5 characters of the SHA-1 hash
- [x] Passphrase generator: 4 to 7 words chosen securely from the EFF list of 7,776, with options for
      word length, capitals, a number and a symbol
- [x] Dashboard: live feedback, strength meter, visual measurements and specific advice

**Security**

- [x] Passwords are not logged, stored or put in URLs
- [x] CSRF protection, rate limits, length limits and security headers
- [x] Debug mode off by default, and the app reachable only from your own computer
- [x] No code that can target a real account

**Deliverables**

- [x] Folder structure, `requirements.txt`, `.gitignore` and `README.md`
- [x] Unit tests
- [x] GitHub Actions workflow that runs the tests on every push and pull request
- [x] `docs/WALKTHROUGH.md`: each module explained, with a suggested commit message

**How it was checked**

- All 258 tests pass on Python 3.10 and 3.13 on Linux. The 233 tests from before the Fortify score
  also passed on your Mac.
- The dashboard was used in Chromium at desktop and phone widths, in light and dark mode.
- After that session, the server log and the page's requests were searched for the test password.
  It was not in the log or in any URL.
- The breach check was run through the app against the real Have I Been Pwned service. `password`
  was reported as breached, and a random password was not. The unit tests use fake replies.

## Not checked yet

- [ ] **Safari and Firefox.**

## Left for you to do

1. [x] Run the tests on your Mac.
2. [ ] Try the breach check with `password`. It should be reported as found millions of times.
3. [ ] Read `docs/WALKTHROUGH.md` beside the code. Practise each "Be ready to explain" answer.
4. [x] Commit the project with Git.
5. [x] Put the GitHub workflow in place.
6. [x] Put the project on GitHub: https://github.com/siri-create/fortify

## Ideas for later (not in your original description)

- [ ] Before any public hosting: HTTPS, a production server and shared rate-limit storage
