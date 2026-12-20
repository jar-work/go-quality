"""A module with every case the analyzer distinguishes."""

import typing
from enum import Enum
from typing import Any, Protocol, cast
from typing import cast as as_type

LIMIT = 10  # module-level code: mutmut never mutates it


def simple(x):
    return x + 1


def branches(a, b, items):
    if a and b or a:
        return [i for i in items if i if i > 0]
    elif b:
        for i in items:
            while i:
                i -= 1
    try:
        pass
    except ValueError:
        pass
    except TypeError:
        pass
    y = 1 if a else 2
    match a:
        case 1:
            pass
        case _:
            pass

    def inner():
        if a:
            return 1

    return y


async def fetch(url):
    return url.lower()


@staticmethod
def lone_static():
    return 1


@property
def decorated():
    return 1


def no_body():
    """Only a docstring."""


def only_none():
    return None


def guarded(x):
    return len(x)


def pragma(x):  # pragma: no mutate
    return x + 1


class Service:
    attr = 2

    def method(self, x):
        return x * 2

    @classmethod
    def build(cls):
        return cls(1)

    @router.get("/x")
    def handler(self):
        return 1

    def __new__(cls):
        return super().__new__(cls)

    class Inner:
        def deep(self):
            return 1


class Color(Enum):
    RED = 1

    def __init__(self, value):
        self.v = value + 1

    def label(self):
        return "c"


class Shape(Protocol):
    def area(self) -> float:
        return 0.0


if typing.TYPE_CHECKING:

    def conditional():
        return 1


def simple():
    return "again"


def suppressed(x: Any) -> typing.Any:
    y = cast(int, x)  # type: ignore[arg-type]  # noqa: F841
    z = as_type(int, x)  # nosec
    return typing.cast(str, y + z)  # pragma: no cover  # pyright: ignore
