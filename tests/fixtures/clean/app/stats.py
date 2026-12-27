"""Calculations used by the monthly report."""


def average(values):
    if not values:
        return 0.0
    return sum(values) / len(values)


def largest(values):
    result = None
    for value in values:
        if result is None or value > result:
            result = value
    return result
