import pytest

from fortify.core import analyzer, rarity
from fortify.core.wordlist import load_words, word_ranks

# The same passwords and scores as the table in README.md.
SAMPLES = [
    ("password", 0, 0),
    ("P@ssw0rd", 0, 0),
    ("Password123$", 1, 2),
    ("31/12/1999", 1, 2),
    ("Dragon2015", 1, 2),
    ("correcthorsebatterystaple", 4, 2),
    ("xk7Q!m2z", 2, 6),
    ("vK9#qLz2!mXw7&Rt", 4, 10),
    ("water-dragon-senorita-explain-animator-undusted", 4, 10),
]


def score(password):
    return rarity.rate(password)["score"]


@pytest.mark.parametrize("password, zxcvbn_score, fortify_score", SAMPLES)
def test_readme_samples(password, zxcvbn_score, fortify_score):
    report = analyzer.analyze(password)
    assert (report["score"], report["fortify"]["score"]) == (zxcvbn_score, fortify_score)


def test_rarer_listed_words_score_higher():
    words = load_words()
    positions = (0, 5_000, 500_000)
    assert [score(words[p]) for p in positions] == sorted(score(words[p]) for p in positions)
    assert score(words[0]) < score(words[500_000])


def test_nothing_on_the_list_scores_above_three():
    # A listed password never needs more guesses than its place on the list,
    # doubled at most twice for a capital and swapped symbols.
    words = load_words()
    assert max(score(w.lower()) for w in words[::20_000] + words[-20:]) <= 3


def test_rank_is_reported_only_for_listed_passwords():
    assert rarity.rate("PASSWORD")["list_rank"] == word_ranks()["password"]
    assert rarity.rate("vK9#qLz2!mXw7&Rt")["list_rank"] is None


def test_disguises_add_little():
    plain = rarity.rate("dragon")["guesses_log10"]
    for disguised in ("Dragon", "DRAGON", "dr@gon"):
        assert plain <= rarity.rate(disguised)["guesses_log10"] <= plain + 1


def test_repeating_a_chunk_adds_little():
    assert score("vK9#" * 4) <= score("vK9#") + 1


@pytest.mark.parametrize("password", ["Dragon2015", "xk7Q!m2z", "İİdragon", "a", " ", "é" * 36, "x" * 72])
def test_pieces_cover_the_password_exactly(password):
    pieces = rarity.rate(password)["pieces"]
    assert pieces[0]["start"] == 0 and pieces[-1]["end"] == len(password)
    assert all(a["end"] == b["start"] for a, b in zip(pieces, pieces[1:]))


@pytest.mark.parametrize("password", ["Dragon2015", "Tr0ub4dor&3xyz", "vK9#qLz2!mXw7&Rt"])
def test_result_never_contains_the_password(password):
    assert password.lower() not in str(rarity.rate(password)).lower()


def test_zxcvbn_working_matches_its_score():
    report = analyzer.analyze("Dragon2015")
    assert 3 <= report["zxcvbn"]["guesses_log10"] < 6      # the band for a score of 1
    assert report["zxcvbn"]["pieces"][-1]["end"] == len("Dragon2015")
