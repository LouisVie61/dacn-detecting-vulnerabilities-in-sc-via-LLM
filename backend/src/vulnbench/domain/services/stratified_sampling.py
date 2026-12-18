"""Seeded stratified sampling and group-aware dev/test split.

All randomness goes through the `random.Random` passed in, so a fixed seed gives the same
dataset every time.
"""

import random
from collections import defaultdict
from collections.abc import Callable, Hashable, Mapping, Sequence


def allocate[K: Hashable](available: Mapping[K, int], total: int) -> dict[K, int]:
    """Spread `total` over strata in proportion to their size (largest remainder), never more
    than a stratum holds. Ties break by stratum order for determinism."""
    keys = list(available)
    capacity = sum(available.values())
    total = min(total, capacity)
    if total <= 0 or capacity == 0:
        return {k: 0 for k in keys}
    exact = {k: total * available[k] / capacity for k in keys}
    result = {k: min(int(exact[k]), available[k]) for k in keys}
    remaining = total - sum(result.values())
    order = sorted(keys, key=lambda k: (-(exact[k] - int(exact[k])), keys.index(k)))
    while remaining > 0:
        progressed = False
        for k in order:
            if remaining and result[k] < available[k]:
                result[k] += 1
                remaining -= 1
                progressed = True
        if not progressed:
            break
    return result


def allocate_equal[K: Hashable](available: Mapping[K, int], total: int) -> dict[K, int]:
    """Spread `total` evenly over strata, never more than a stratum holds; what a small stratum
    cannot take goes to the others. Used when every stratum needs its own estimate."""
    keys = sorted(available, key=str)
    result = {k: 0 for k in keys}
    remaining = min(total, sum(available.values()))
    while remaining > 0:
        open_keys = [k for k in keys if result[k] < available[k]]
        share = max(remaining // len(open_keys), 1)
        for k in open_keys:
            give = min(share, available[k] - result[k], remaining)
            result[k] += give
            remaining -= give
            if remaining == 0:
                break
    return result


def stratified_pick[T, K: Hashable](
    items: Sequence[T], stratum: Callable[[T], K], total: int, rng: random.Random
) -> list[T]:
    """Pick `total` items spread over strata in proportion to stratum size."""
    by_stratum: dict[K, list[T]] = defaultdict(list)
    for item in items:
        by_stratum[stratum(item)].append(item)
    keys = sorted(by_stratum, key=str)
    quota = allocate({k: len(by_stratum[k]) for k in keys}, total)
    picked: list[T] = []
    for k in keys:
        picked.extend(rng.sample(by_stratum[k], quota[k]))
    return picked


def split_groups(
    group_stratum: Mapping[str, str], dev_share: float, rng: random.Random
) -> frozenset[str]:
    """Choose dev groups: about `dev_share` of the groups in each stratum (at least one when the
    stratum has three or more groups). Every other group is test."""
    if not 0 <= dev_share < 1:
        raise ValueError("dev_share must be in [0, 1)")
    by_stratum: dict[str, list[str]] = defaultdict(list)
    for group, stratum in sorted(group_stratum.items()):
        by_stratum[stratum].append(group)
    dev: set[str] = set()
    for stratum in sorted(by_stratum):
        groups = by_stratum[stratum]
        count = round(len(groups) * dev_share)
        if count == 0 and len(groups) >= 3 and dev_share > 0:
            count = 1
        dev.update(rng.sample(groups, count))
    return frozenset(dev)
