"""Entry point of the `vulnbench` command: `vulnbench dataset ...` and `vulnbench bench ...`."""

import sys
import warnings

# The google-genai SDK has a bad escape string in a docstring: SyntaxWarning on first import.
warnings.filterwarnings("ignore", category=SyntaxWarning)

import typer  # noqa: E402

from vulnbench.adapters.inbound.cli.bench_commands import build_bench_app  # noqa: E402
from vulnbench.adapters.inbound.cli.dataset_commands import build_dataset_app  # noqa: E402
from vulnbench.bootstrap.container import build_batch  # noqa: E402
from vulnbench.bootstrap.settings import load_bench_settings  # noqa: E402


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8")
    services = build_batch(load_bench_settings(), progress=_progress)
    app = typer.Typer(
        help="Benchmark of vulnscan: build frozen datasets, run configurations, score runs.",
        no_args_is_help=True,
    )
    app.add_typer(build_dataset_app(services), name="dataset")
    app.add_typer(build_bench_app(services), name="bench")
    app()


def _progress(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
