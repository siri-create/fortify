import pytest

from fortify.core import policy


@pytest.mark.parametrize("password, old, nist", [
    ("Password1!", True, False),                    # meets every old rule, but too short
    ("walnut-orbit-canyon-velvet", False, True),    # long, but no capital or digit
    ("Walnut-orbit-canyon-7", True, True),
    ("password", False, False),
])
def test_policies(password, old, nist):
    assert [p["accepted"] for p in policy.compare(password)] == [old, nist]


def test_nist_blocklist_checks_whole_password_only():
    rules = policy.compare("DRAGON")[1]["rules"]
    assert rules[1]["passed"] is False
    rules = policy.compare("dragon-orbit-canyon-velvet")[1]["rules"]
    assert rules[1]["passed"] is True
