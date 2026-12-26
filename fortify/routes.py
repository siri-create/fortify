"""Web addresses. Every route that takes a password uses POST with a JSON body."""

from flask import Blueprint, jsonify, render_template

from .core import analyzer, attacks, breach, defence, hashing, passphrase
from .security import (limiter, read_defence_options, read_passphrase_options,
                       read_password)

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    return render_template("index.html")


@bp.post("/api/analyze")
@limiter.limit("120 per minute")     # runs while typing, so it needs a higher limit
def analyze():
    return jsonify(analyzer.analyze(read_password()))


@bp.post("/api/attack")
@limiter.limit("6 per minute")       # each attack can use several seconds of processor time
def attack():
    return jsonify(attacks.simulate(read_password()))


@bp.post("/api/hash")
@limiter.limit("10 per minute")      # slow on purpose, so easy to abuse
def hash_demo():
    return jsonify(hashing.compare(read_password()))


@bp.post("/api/breach")
@limiter.limit("10 per minute")
def breach_check():
    return jsonify(breach.check(read_password()))


@bp.post("/api/passphrase")
@limiter.limit("30 per minute")
def make_passphrase():
    return jsonify(passphrase.generate(**read_passphrase_options()))


@bp.post("/api/defence")
@limiter.limit("60 per minute")
def defence_simulator():
    password, options = read_defence_options()
    return jsonify(defence.simulate(password, **options))
