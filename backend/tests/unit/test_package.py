import vulnscan


def test_package_exposes_version() -> None:
    assert vulnscan.__version__ == "0.0.1"
