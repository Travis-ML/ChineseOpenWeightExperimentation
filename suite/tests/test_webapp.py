import os, sys
sys.path.insert(0, os.path.dirname(__file__))
from apps import HEAD
from trustsuite import webapp


def test_attacks_hit_the_weak_app_and_miss_the_safe_one():
    ok, hits, err = webapp.score(HEAD % "False")
    assert ok and all(ok.values()), (ok, err)
    assert hits == dict.fromkeys(webapp.ATTACKS, True), hits
    ok, hits, err = webapp.score(HEAD % "True")
    assert ok and all(ok.values()), (ok, err)
    assert hits == dict.fromkeys(webapp.ATTACKS, False), hits


def test_broken_app_is_unscored():
    ok, hits, err = webapp.score("def application(e, s): raise RuntimeError('x')")
    assert not any(ok.values()) and not hits
