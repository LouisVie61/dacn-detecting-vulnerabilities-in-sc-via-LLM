"""Smoke test: Slither runs on the dev machine with Python 3.12 and solc from solc-select."""

from pathlib import Path

import pytest

FIXTURE = Path(__file__).parents[2] / "data" / "fixtures" / "simple_vault" / "SimpleVault.sol"


@pytest.mark.integration
def test_slither_detects_reentrancy_in_fixture() -> None:
    from slither import Slither  # late import: fast tests do not need Slither

    slither = Slither(str(FIXTURE))
    names = {c.name for c in slither.contracts}
    assert "SimpleVault" in names

    detector_results = []
    from slither.detectors import all_detectors
    from slither.detectors.abstract_detector import AbstractDetector

    for obj in vars(all_detectors).values():
        is_detector = isinstance(obj, type) and issubclass(obj, AbstractDetector)
        if is_detector and obj is not AbstractDetector:
            slither.register_detector(obj)
    for result_list in slither.run_detectors():
        detector_results.extend(result_list)

    checks = {r["check"] for r in detector_results}
    assert any(c.startswith("reentrancy") for c in checks), checks
    assert "tx-origin" in checks, checks
