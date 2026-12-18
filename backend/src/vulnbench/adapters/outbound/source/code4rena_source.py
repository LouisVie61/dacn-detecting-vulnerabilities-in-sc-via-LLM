"""Code4rena contests (L3, L4): High/Medium findings from the published reports.

Input, under one folder:
- `contests.json`: contest name and start date (from the report page metadata),
- `_reports/<contest>.html`: the report page from code4rena.com/reports/<contest>,
- `repos/<contest>/`: the contest repo, checked out at the commit the report links to,
- `_npm/<contest>/node_modules/`: npm packages the contest imports but does not vendor, at the
  version its `package.json` pins (`.sol` files only; listed in `_npm/npm-lock.json`).

Each finding section of a report links to the lines that show it (`.../blob/<commit>/<path>#Lx-Ly`).
One sample is one file of one contest that has finding lines, bundled with everything it
imports; its labels are all finding lines inside the bundle, so a finding spread over several
files is kept. Lines linked at another commit are moved to the checked-out version with a line
diff; lines that changed in between are dropped (counted in `notes`).

Layers come from the contest start date: L3 up to 2025-01-31 (before both model cutoffs),
L4 from 2025-03-01 to 2026-03-31 (after 3.1, before 3.5). February 2025 and April 2026 are the
buffer months of the two models and are left out.
"""

import difflib
import hashlib
import html
import json
import re
import subprocess
from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from vulnbench.adapters.outbound.source.git_revision import head_commit
from vulnbench.adapters.outbound.source.import_closure import ImportResolver
from vulnbench.application.dto.benchmark import SourceRevision
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.errors import InvalidBenchmarkSample
from vulnbench.domain.services.finding_title_class import class_from_title
from vulnbench.domain.value_objects.dataset_layer import (
    DatasetLayer,
    LabelOrigin,
    SampleVariant,
)
from vulnbench.domain.value_objects.ground_truth_label import GroundTruthLabel
from vulnscan.domain.errors import InvalidCodeBundle
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

URL = "https://code4rena.com/reports"
DATE_BASIS = "contest start (code4rena.com report metadata)"
L3_END = date(2025, 1, 31)
L4_START = date(2025, 3, 1)
L4_END = date(2026, 3, 31)
MAX_LABEL_SPAN = 50  # a link covering more lines than this points at a whole contract

_HEADING = re.compile(r"<h[12][^>]*>(.*?)</h[12]>", re.S)
_FINDING = re.compile(r"\[([HM])-(\d+)\]\s*(.*)", re.S)
_TAG = re.compile(r"<[^>]+>")


@dataclass(frozen=True, slots=True)
class LinkedLines:
    commit: str
    path: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class ReportFinding:
    id: str  # H-01, M-03
    title: str
    links: tuple[LinkedLines, ...]


def parse_report(page: str, contest: str) -> list[ReportFinding]:
    """High/Medium sections of the rendered report (the escaped JSON copy after it is ignored)."""
    cut = page.find("\\u003ch2")
    rendered = page[:cut] if cut > 0 else page
    link = re.compile(
        rf"https://github\.com/code-423n4/{re.escape(contest)}/blob/([\w.-]+)/"
        r"([^\"'<>()\s#]+\.sol)#L(\d+)(?:-L(\d+))?"
    )
    headings = list(_HEADING.finditer(rendered))
    findings: list[ReportFinding] = []
    for i, heading in enumerate(headings):
        text = html.unescape(_TAG.sub("", heading.group(1))).strip()
        match = _FINDING.match(text)
        if match is None:
            continue
        end = headings[i + 1].start() if i + 1 < len(headings) else len(rendered)
        links = tuple(
            dict.fromkeys(
                LinkedLines(m.group(1), m.group(2), int(m.group(3)), int(m.group(4) or m.group(3)))
                for m in link.finditer(rendered[heading.end() : end])
            )
        )
        findings.append(
            ReportFinding(
                f"{match.group(1)}-{int(match.group(2)):02d}",
                " ".join(match.group(3).split()),
                links,
            )
        )
    return findings


def map_lines(old: str, new: str, lines: range) -> list[int]:
    """Line numbers of `lines` (1-based, in `old`) inside `new`; lines that changed are lost."""
    if old == new:
        return list(lines)
    matcher = difflib.SequenceMatcher(None, old.splitlines(), new.splitlines(), autojunk=False)
    mapped: list[int] = []
    for tag, i1, i2, j1, _ in matcher.get_opcodes():
        if tag != "equal":
            continue
        mapped += [j1 + (n - 1 - i1) + 1 for n in lines if i1 <= n - 1 < i2]
    return sorted(mapped)


def layer_for(start: date) -> DatasetLayer | None:
    if start <= L3_END:
        return DatasetLayer.L3_C4_2024
    if L4_START <= start <= L4_END:
        return DatasetLayer.L4_C4_RECENT
    return None


def _is_test_file(path: str) -> bool:
    low = path.lower()
    return low.endswith(".t.sol") or "/test/" in f"/{low}" or "/mock" in f"/{low}"


class Code4renaSource:
    def __init__(self, root: Path, extra_roots: tuple[Path, ...] = ()) -> None:
        self._root = root
        self._extra = extra_roots
        self.notes: dict[str, int] = defaultdict(int)

    def _contests(self) -> list[dict[str, str]]:
        data = json.loads((self._root / "contests.json").read_text(encoding="utf-8"))
        return sorted(data, key=lambda c: c["name"])

    def revision(self) -> SourceRevision:
        digest = hashlib.sha256()
        for contest in self._contests():
            repo = self._root / "repos" / contest["name"]
            digest.update(f"{contest['name']}@{head_commit(repo)}\n".encode())
        npm_lock = self._root / "_npm" / "npm-lock.json"
        if npm_lock.is_file():
            digest.update(npm_lock.read_bytes())
        return SourceRevision("code4rena", URL, f"contests-sha256:{digest.hexdigest()[:16]}")

    def load(self) -> tuple[BenchmarkSample, ...]:
        samples: list[BenchmarkSample] = []
        for contest in self._contests():
            start = date.fromisoformat(contest["start"])
            layer = layer_for(start)
            if layer is None:
                self.notes["contest outside L3/L4 windows"] += 1
                continue
            repo = self._root / "repos" / contest["name"]
            page = self._root / "_reports" / f"{contest['name']}.html"
            if not (repo / ".git").exists() or not page.is_file():
                self.notes["contest without repo or report"] += 1
                continue
            findings = parse_report(page.read_text(encoding="utf-8"), contest["name"])
            samples += self._contest_samples(contest["name"], repo, findings, layer, start)
        return tuple(samples)

    def _contest_samples(
        self,
        contest: str,
        repo: Path,
        findings: list[ReportFinding],
        layer: DatasetLayer,
        start: date,
    ) -> list[BenchmarkSample]:
        head = head_commit(repo)
        # repo path -> list of (finding, lines in the checked-out file)
        lines_by_file: dict[str, list[tuple[ReportFinding, list[int]]]] = defaultdict(list)
        for finding in findings:
            per_file: dict[str, set[int]] = defaultdict(set)
            for link in finding.links:
                if link.end - link.start + 1 > MAX_LABEL_SPAN:
                    self.notes["label link spans a whole contract"] += 1
                    continue
                current = repo / link.path
                if not current.is_file():
                    self.notes["label file missing at checkout"] += 1
                    continue
                now = current.read_text(encoding="utf-8", errors="replace")
                span = range(link.start, link.end + 1)
                if re.fullmatch(r"[0-9a-f]{40}", link.commit) and link.commit != head:
                    then = self._show(repo, link.commit, link.path)
                    if then is None:
                        self.notes["label commit not fetched"] += 1
                        continue
                    mapped = map_lines(then, now, span)
                    if len(mapped) < len(span):
                        self.notes["label lines changed between commits"] += 1
                else:
                    mapped = list(span)
                n_lines = len(now.splitlines())
                mapped = [n for n in mapped if 1 <= n <= n_lines]
                if mapped:
                    per_file[link.path].update(mapped)
            for path, lines in per_file.items():
                lines_by_file[path].append((finding, sorted(lines)))

        resolver = ImportResolver(repo, (*self._extra, self._root / "_npm" / contest))
        samples: list[BenchmarkSample] = []
        for main_rel in sorted(lines_by_file):
            if _is_test_file(main_rel):
                self.notes["finding only in a test or mock file"] += 1
                continue
            closure = resolver.closure(repo / main_rel)
            if closure.missing:
                self.notes["bundle with unresolved imports"] += 1
            main_bundle = closure.bundle_path_of(repo / main_rel)
            if main_bundle is None:
                continue
            labels: list[GroundTruthLabel] = []
            for repo_path, entries in sorted(lines_by_file.items()):
                bundle_path = closure.bundle_path_of(repo / repo_path)
                if bundle_path is None:
                    continue
                for finding, finding_lines in entries:
                    labels.append(
                        GroundTruthLabel(
                            file=bundle_path,
                            lines=tuple(finding_lines),
                            category=class_from_title(finding.title),
                            source_category=f"{finding.id} {finding.title}"[:200],
                        )
                    )
            main_findings = sorted(
                (f for f, _ in lines_by_file[main_rel]), key=lambda f: (f.id[0] != "H", f.id)
            )
            key = f"c4:{contest}/{main_bundle}"
            try:
                samples.append(
                    BenchmarkSample(
                        id=f"{key}:{SampleVariant.ORIGINAL}",
                        layer=layer,
                        variant=SampleVariant.ORIGINAL,
                        group=f"c4:{contest}",
                        source="code4rena",
                        original_id=f"{contest}@{head}:{main_rel}",
                        files=tuple(SourceFile(p, t) for p, t in sorted(closure.files.items())),
                        main_path=main_bundle,
                        labels=tuple(labels),
                        label_origin=LabelOrigin.AUDIT_REPORT,
                        category=class_from_title(main_findings[0].title),
                        source_date=start,
                        date_basis=DATE_BASIS,
                    )
                )
            except (InvalidBenchmarkSample, InvalidCodeBundle):
                self.notes["sample rejected by validation"] += 1
        return samples

    @staticmethod
    def _show(repo: Path, commit: str, path: str) -> str | None:
        result = subprocess.run(
            ["git", "show", f"{commit}:{path}"],
            cwd=repo,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        return result.stdout if result.returncode == 0 else None
