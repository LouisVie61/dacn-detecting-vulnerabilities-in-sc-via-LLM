"""Place a sample before or after a model's knowledge cutoff, with a buffer zone between."""

from datetime import date

from vulnbench.domain.value_objects.dataset_layer import CutoffSide


def _month_index(year: int, month: int) -> int:
    return year * 12 + (month - 1)


def cutoff_side(
    sample_date: date, cutoff_year: int, cutoff_month: int, buffer_months: int = 1
) -> CutoffSide:
    """Before: up to the end of the cutoff month. Buffer: the next `buffer_months` months
    (excluded from analysis). After: everything later."""
    if not 1 <= cutoff_month <= 12 or buffer_months < 0:
        raise ValueError("invalid cutoff month or buffer")
    distance = _month_index(sample_date.year, sample_date.month) - _month_index(
        cutoff_year, cutoff_month
    )
    if distance <= 0:
        return CutoffSide.BEFORE
    if distance <= buffer_months:
        return CutoffSide.BUFFER
    return CutoffSide.AFTER
