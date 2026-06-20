import random

from ufp import parse
from ufp.record import Record


def test_random_garbage_never_raises():
    for _ in range(20):
        data = bytes(random.randint(0, 255) for _ in range(random.randint(0, 5000)))
        list(parse(data))
