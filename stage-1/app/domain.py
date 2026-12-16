"""The arithmetic of the specification: fix-by days and exposure weights.

Kept apart from the state so the rules can be read, and tested, on their own.
"""
from __future__ import annotations

# §9: severity floor -> days to fix.
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

# §11: the multipliers of an exploited and an overdue exposure.
EXPLOITED = 10
OVERDUE = 5


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (§9).

    Set when the exposure opens and never changed afterwards.
    """
    for floor, days in BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + BANDS[-1][1]


def weight(criticality: int, severity: int, exploited_day: int | None, day: int,
           due: int) -> int:
    """An open exposure's weight on `day` (§11)."""
    value = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        value *= EXPLOITED
    if day > due:
        value *= OVERDUE
    return value
