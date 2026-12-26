import re

from agentic_security.ids import BASE62, new_id
from agentic_security.poisoned_resource import pages


def test_base62_is_digits_then_letters():
    assert BASE62 == "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def test_new_id_is_prefix_underscore_and_24_base62_characters():
    assert re.fullmatch(r"run_[0-9A-Za-z]{24}", new_id("run"))


def test_new_id_takes_a_length():
    assert re.fullmatch(r"seed_[0-9A-Za-z]{8}", new_id("seed", length=8))


def test_new_ids_differ():
    assert len({new_id("run") for _ in range(100)}) == 100


def test_pages_uses_the_shared_scheme():
    assert pages.new_id is new_id
    assert re.fullmatch(
        r"run_[0-9A-Za-z]{24}", pages.Page(base_url="http://127.0.0.1").id
    )
