"""Benchmark domain errors."""

from vulnscan.domain.errors import DomainError


class InvalidBenchmarkSample(DomainError):
    """Evaluation sample whose labels do not fit its code (missing file, line past the end)."""
