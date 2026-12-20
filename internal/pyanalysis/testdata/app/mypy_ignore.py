# mypy: ignore-errors


def typed(x: int) -> str:
    return x  # mypy: disable-error-code="return-value"


# mypy: allow-untyped-defs
