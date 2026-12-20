def before():
    return 1


# pragma: no mutate block
def after():
    return 2


class Late:
    def method(self):
        return 3


class Marked:
    # pragma: no mutate start
    def first(self):
        return 4

    # pragma: no mutate end

    def second(self):
        return 5


class Ignored:  # pragma: no mutate block
    def third(self):
        return 6
