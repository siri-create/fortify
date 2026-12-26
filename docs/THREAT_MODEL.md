# Fortify threat model

A threat model is a short, honest statement of what a tool defends against, what it
does not, and what you are trusting. This one is deliberately plain, so you can
explain it.

## What Fortify is for

Fortify is a **learning tool**. It helps you understand how passwords are attacked
and defended, and it gives feedback on passwords you type into it on your own
computer. It is not a security product for protecting real accounts.

## What it helps with

- **Judging a password.** Entropy, pattern detection, a common-password check, a
  zxcvbn score, and specific advice.
- **Seeing attacks.** An offline attack on a stolen hash (the attack simulation) and
  an online attack on a login page (the defence simulator).
- **Understanding storage.** Why fast hashes such as SHA-256 are wrong for passwords,
  why salting matters, and why bcrypt and Argon2id are slow on purpose.
- **Understanding defences.** How rate limits, lockouts and two-factor authentication
  change the time to break in.
- **Checking breaches privately.** It asks Have I Been Pwned using k-anonymity, so the
  password never leaves your computer.

## What it does not do

- **It does not prove a password is safe.** "Strong" and "not cracked" are estimates
  from a small, local attack. A real attacker has far larger wordlists and faster
  hardware.
- **It does not protect a reused password.** If the same password is used elsewhere and
  leaks there, its strength here does not matter.
- **It does not stop phishing, malware or shoulder-surfing.** A password typed on a
  compromised device is lost however strong it is.
- **It does not store or manage passwords.** It is not a password manager, and it keeps
  nothing between requests.
- **It does not harden a real login.** The defence simulator is a model, not a working
  rate limiter or lockout.

## What you are trusting

- **Your own computer.** Fortify runs locally. If your machine is compromised, anything
  you type is exposed.
- **The Python packages it uses.** These are listed in `requirements.txt`.
- **Have I Been Pwned,** but only with the first 5 characters of a SHA-1 hash, which does
  not identify the password.

## What Fortify is careful about

- Passwords are never logged, stored, or put in a URL.
- Answers return positions and counts, not the password.
- Attacks only ever run on a password typed into the app. No code accepts a username,
  account or website to attack.
- The app listens on your computer only, keeps debug mode off, and sets CSRF protection,
  rate limits, input limits and security headers.

## If this were ever made real

This is a development build. Before it faced the public internet it would need, at least:
HTTPS, a production web server in place of Flask's development server, rate-limit storage
shared across processes, and a security review. Until then, run it only on your own
machine.
