# AI Detecting Vulnerabilities in Smart Contracts

Detects vulnerabilities in Solidity smart contracts with an LLM as the main reasoner, supported by deterministic checks in code. Every finding must point to real code; findings that cannot be located are separated from the report.

> Research software, under construction. A clean report does not mean a contract is safe. Scan only code you are allowed to analyze.

## What it does

- `C0`: plain Slither, the baseline.
- `C2a-v2` (default): Gemini fills in a review sheet for each function, then looks again at the doubtful functions chosen in code. At most two calls per scan, each retried once.
- `C2b-F1a` (experimental): as `C2a-v2`, with code facts read from Slither added to the first call. It scored lower than `C2a-v2` in our evaluation and is kept for reference.
- Checks that every finding points to a real file, function and line, and that suggested fixes compile.
- Writes JSON, Markdown and HTML reports, keeps the scan history and a hash-chained audit log.
- Runs from the command line, a web API or a React interface.

Earlier versions keep their own branch: `c0-c1` (Slither and a single LLM call) and `c2a` (findings through tool calls). Their configurations are no longer in this version.

## Requirements

Python 3.12, [uv](https://docs.astral.sh/uv/), and a Google Gemini API key for LLM scans. Node.js is needed for the web interface.

## Installation

Clone this repository, then:

```bash
cd backend
uv sync
cp .env.example .env
```

Put `GOOGLE_API_KEY` in `.env` and never commit that file. The matching `solc` version is installed on first use from the `pragma` of the main file, which needs network access.

Source code is sent to Google Gemini when you scan with `C2a-v2`. Use `C0` for code that must stay on your machine.

## Usage

Run in `backend/`:

```bash
uv run vulnscan scan data/fixtures/simple_vault/SimpleVault.sol -f md -f html
uv run vulnscan scan data/fixtures/simple_vault/SimpleVault.sol -c C0
uv run vulnscan history
uv run vulnscan show <id> -f html
uv run vulnscan audit-verify
```

Reports, history, logs and the LLM cache are stored in `backend/var/`.

Web interface:

```bash
cd frontend
npm install
npm run build
cd ../backend
uv run vulnscan-web
```

Then open http://127.0.0.1:8000. The API reference is at http://127.0.0.1:8000/docs.

## Project structure

```
backend/
  src/vulnscan/    the scanner
    domain/        entities, value objects, domain services (standard library only)
    application/   ports, use cases, pipeline, prompts, configurations
    adapters/      inbound (CLI, web) and outbound (compilation, Slither, LLM, storage, reports)
    bootstrap/     wiring
  src/vulnbench/   benchmark of the scanner; imports vulnscan, never the reverse
  tests/
  data/            sample contracts
frontend/          React, TypeScript, Tailwind
```

The code follows Hexagonal Architecture: adapters depend on the application, the application on the domain. `uv run lint-imports` enforces it. The evaluation datasets are not part of this repository.

## Tests

In `backend/`:

```bash
uv run pytest
uv run solc-select use 0.8.19 --always-install   # once, before the integration tests
uv run pytest -m integration   # real solc and Slither
uv run ruff check .
uv run mypy
uv run lint-imports
```

In `frontend/`: `npm test` and `npm run build`.

## Author

Triệu Cao Tấn, student, Faculty of Information Technology (Khoa Công nghệ thông tin).
