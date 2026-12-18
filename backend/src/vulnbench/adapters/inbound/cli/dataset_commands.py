"""Commands `vulnbench dataset ...`."""

from typing import Annotated

import typer

from vulnbench.adapters.inbound.cli.batch_services import BatchServices
from vulnbench.application.dto.dataset import BuildDatasetRequest, DeriveDatasetRequest
from vulnbench.application.experiments.dataset_plan import OPTION_B, OPTION_B_FULL
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass

PLANS = {OPTION_B.name: OPTION_B, OPTION_B_FULL.name: OPTION_B_FULL}


def build_dataset_app(services: BatchServices) -> typer.Typer:
    dataset = typer.Typer(add_completion=False, help="Build the frozen evaluation dataset.")

    @dataset.command("build")
    def build_command(
        name: Annotated[
            str, typer.Option("--name", help="Manifest name, e.g. v1-5-layers-unfiltered")
        ],
        plan: Annotated[str, typer.Option("--plan")] = OPTION_B.name,
    ) -> None:
        """Clean, compile-check, sample and freeze the dataset (takes several minutes)."""
        if plan not in PLANS:
            raise typer.BadParameter(f"Unknown plan {plan!r}; known: {', '.join(PLANS)}")
        report = services.build_dataset().execute(BuildDatasetRequest(PLANS[plan], name))
        typer.echo(f"Manifest {report.manifest_name} sha256 {report.manifest_sha256}")
        for key, count in report.counts.items():
            typer.echo(f"  {key}: {count}")
        typer.echo(f"Dropped: {len(report.dropped)}")
        for d in report.dropped:
            typer.echo(f"  {d.sample_id}: {d.reason}")
        typer.echo(f"Near duplicates across layers: {report.near_duplicates}")
        typer.echo(f"Identifiers renamed in clean variants: {report.renamed_identifiers}")

    @dataset.command("derive")
    def derive_command(
        parent: Annotated[str, typer.Option("--from", help="Frozen manifest to start from")],
        name: Annotated[
            str, typer.Option("--name", help="New manifest name, e.g. v2-5-layers-slither-filtered")
        ],
        require_static_analysis: Annotated[
            bool,
            typer.Option(
                "--require-static-analysis/--no-require-static-analysis",
                help="Drop samples the static analyzer (C0) cannot run on",
            ),
        ] = True,
        relabel: Annotated[
            list[str] | None,
            typer.Option(
                "--relabel", help="SOURCE_CATEGORY=class, e.g. Unchecked-Send=access_control"
            ),
        ] = None,
        note: Annotated[str, typer.Option("--note", help="Why the dataset was derived")] = "",
        drop: Annotated[
            list[str] | None,
            typer.Option("--drop", help="Sample id to leave out; repeatable"),
        ] = None,
        keep_variance_subset: Annotated[
            bool,
            typer.Option(
                "--keep-variance-subset",
                help="Reuse the parent's variance subset (repeat runs already made stay valid)",
            ),
        ] = False,
    ) -> None:
        """Copy a frozen dataset, drop samples C0 cannot analyze and/or fix label classes; every
        other sample keeps its id, files, labels and split."""
        mapping: dict[str, VulnerabilityClass] = {}
        for item in relabel or []:
            category, _, cls = item.partition("=")
            try:
                mapping[category] = VulnerabilityClass(cls)
            except ValueError as exc:
                raise typer.BadParameter(f"Bad --relabel {item!r}: {exc}") from exc
        report = services.derive_dataset().execute(
            DeriveDatasetRequest(
                parent=parent,
                name=name,
                require_static_analysis=require_static_analysis,
                relabel=mapping,
                variance_subset_size=OPTION_B_FULL.variance_subset_size,
                note=note,
                drop_ids=tuple(drop or ()),
                keep_variance_subset=keep_variance_subset,
            )
        )
        typer.echo(f"Manifest {report.manifest_name} sha256 {report.manifest_sha256}")
        for key, count in report.counts.items():
            typer.echo(f"  {key}: {count}")
        typer.echo(f"Dropped: {len(report.dropped)}")
        for d in report.dropped:
            typer.echo(f"  {d.sample_id}: {d.reason}")
        typer.echo(f"Labels relabeled: {report.relabeled_labels}")

    return dataset
