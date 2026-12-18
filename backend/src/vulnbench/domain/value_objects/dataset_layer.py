from enum import StrEnum


class DatasetLayer(StrEnum):
    """The five data layers of the evaluation plan."""

    L1_SMARTBUGS = "L1-smartbugs"
    L2_SOLIDIFI = "L2-solidifi"
    L3_C4_2024 = "L3-c4-2024"
    L4_C4_RECENT = "L4-c4-recent"
    L5_SELF_BUILT = "L5-self-built"


class SampleVariant(StrEnum):
    """`original`: code as published. `clean`: comments blanked and revealing names renamed,
    line numbers unchanged. `transformed`: behavior-preserving rewrite (L5)."""

    ORIGINAL = "original"
    CLEAN = "clean"
    TRANSFORMED = "transformed"


class LabelOrigin(StrEnum):
    """Where a ground-truth label comes from; metrics are reported per origin, never mixed."""

    HUMAN = "human"
    INJECTED = "injected"
    AUDIT_REPORT = "audit_report"


class CutoffSide(StrEnum):
    """Position of a sample's date relative to a model's knowledge cutoff."""

    BEFORE = "before"
    BUFFER = "buffer"
    AFTER = "after"


class DatasetSplit(StrEnum):
    DEV = "dev"
    TEST = "test"
