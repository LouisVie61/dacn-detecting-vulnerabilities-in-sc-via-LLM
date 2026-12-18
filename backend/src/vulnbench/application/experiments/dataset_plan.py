"""Evaluation dataset plan (Option B).

Changing any value here changes the dataset; build a manifest with a new name instead of
overwriting a frozen one.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from vulnbench.domain.value_objects.dataset_layer import DatasetLayer, SampleVariant

MATCH_TOLERANCE_LINES = 3

MODEL_CUTOFFS: Mapping[str, tuple[int, int]] = MappingProxyType(
    {
        "gemini-3.1-flash-lite": (2025, 1),
        "gemini-3.5-flash-lite": (2026, 3),
    }
)

_LOC_BOUNDS = ((100, "<100"), (300, "100-300"), (1000, "300-1000"))


def loc_bucket(loc: int) -> str:
    for bound, name in _LOC_BOUNDS:
        if loc < bound:
            return name
    return ">1000"


@dataclass(frozen=True, slots=True)
class LayerPlan:
    """`per_category` None takes every usable sample. `revealing_names` is a regex: identifiers
    it finds are renamed in the clean variant (they hint at the label)."""

    layer: DatasetLayer
    variants: tuple[SampleVariant, ...]
    per_category: int | None
    revealing_names: str

    def is_revealing(self, name: str) -> bool:
        return re.search(self.revealing_names, name) is not None


@dataclass(frozen=True, slots=True)
class DatasetPlan:
    name: str
    seed: int
    dev_share: float
    variance_subset_size: int
    near_duplicate_threshold: float
    buffer_months: int
    layers: tuple[LayerPlan, ...]
    model_cutoffs: Mapping[str, tuple[int, int]] = field(default_factory=lambda: MODEL_CUTOFFS)


# SmartBugs-curated: a few contract and variable names name the bug (`Reentrancy_insecure`).
_SMARTBUGS_REVEALING = r"(?i)vuln|bug|exploit|attack|hack|insecure|unsafe|reentran"
# SolidiFI: injected snippets carry the bug type in their names (`bug_tmstmp12`, `play_TOD7`).
_SOLIDIFI_REVEALING = r"bug|re_ent|intou|_TOD|^TOD|tmstmp|txorigin|unchk"

OPTION_B = DatasetPlan(
    name="option-b",
    seed=20261115,
    dev_share=0.10,
    variance_subset_size=30,
    near_duplicate_threshold=0.9,
    buffer_months=1,
    layers=(
        LayerPlan(
            DatasetLayer.L1_SMARTBUGS,
            (SampleVariant.ORIGINAL, SampleVariant.CLEAN),
            per_category=None,
            revealing_names=_SMARTBUGS_REVEALING,
        ),
        LayerPlan(
            DatasetLayer.L2_SOLIDIFI,
            (SampleVariant.CLEAN,),
            per_category=20,
            revealing_names=_SOLIDIFI_REVEALING,
        ),
    ),
)

# Code4rena and self-built code carry no label hints in names or comments: original only.
_NO_RENAMES = r"(?!)"

# All five layers. L1 and L2 come first with the same seed, so they draw the same samples as
# OPTION_B (manifest v0-pilot-2-layers). L3 is capped at 10 per class (about 60 samples);
# L4 and L5 take all.
OPTION_B_FULL = DatasetPlan(
    name="option-b-full",
    seed=OPTION_B.seed,
    dev_share=OPTION_B.dev_share,
    variance_subset_size=OPTION_B.variance_subset_size,
    near_duplicate_threshold=OPTION_B.near_duplicate_threshold,
    buffer_months=OPTION_B.buffer_months,
    layers=(
        *OPTION_B.layers,
        LayerPlan(
            DatasetLayer.L3_C4_2024,
            (SampleVariant.ORIGINAL,),
            per_category=10,
            revealing_names=_NO_RENAMES,
        ),
        LayerPlan(
            DatasetLayer.L4_C4_RECENT,
            (SampleVariant.ORIGINAL,),
            per_category=None,
            revealing_names=_NO_RENAMES,
        ),
        LayerPlan(
            DatasetLayer.L5_SELF_BUILT,
            (SampleVariant.ORIGINAL,),
            per_category=None,
            revealing_names=_NO_RENAMES,
        ),
    ),
)
