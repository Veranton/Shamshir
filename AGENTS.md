# Repository Guidelines

## Project Structure

Shamshir is a Rust 2024 Cargo package. Application code is in `src/`: `assessment.rs` plans categories, `collector.rs` gathers Linux evidence, `baseline.rs` evaluates checks, `model.rs` connects to compatible local model servers, and `api.rs`, `store.rs`, and `report.rs` handle HTTP requests and saved reports. The CLI is in `main.rs`. Integration tests and JSON fixtures are in `tests/`; `openapi.yaml` documents the HTTP API. Build output and local assessment data belong in ignored `target/` and `shamshir-data/` directories.

## Build and Development Commands

- `cargo build --locked` builds the application using the committed dependency lockfile.
- `cargo run -- collect` writes a Linux evidence snapshot to standard output.
- `SHAMSHIR_API_TOKEN=... cargo run -- serve` starts the API on loopback. Configure the token and optional model settings through environment variables described in `README.md`.
- `SHAMSHIR_MODEL_PROVIDER=omlx SHAMSHIR_MODEL=<model-id> cargo run -- model-check` checks connectivity and inference against the selected model server.
- `cargo fmt --check` checks formatting. Run `cargo fmt` to apply Rust formatting.
- `cargo clippy --locked --all-targets -- -D warnings` checks all targets for lint warnings.
- `cargo test --locked` runs unit and integration tests. Live collection tests require Linux. The API and snapshot tests also run on macOS.

## Style and Testing

Use standard Rust formatting with four-space indentation. Name modules and functions in `snake_case`, and types and enums in `UpperCamelCase`. Keep category identifiers and stable finding IDs consistent across the assessment catalog, baseline evaluator, API schema, fixtures, and reports. Add test cases to `tests/assessment.rs`, name tests for the behavior they verify, and put reusable JSON snapshots in `tests/fixtures/`. Cover both missing evidence and passing or failing evidence when changing a baseline rule.

## Security and Configuration

Keep collection read-only. Do not pass user-controlled input to shell commands; keep subprocess paths and arguments fixed. Model output is advisory and must not alter deterministic findings. Bind the API to loopback, use bearer tokens for run endpoints, and do not commit secrets, local snapshots, or assessment data. Update `openapi.yaml` when changing API request or response types.

## Commits and Pull Requests

The available Git history contains only the initial project commit, so it does not establish a commit message convention. Use concise imperative subjects, such as `Add service inventory category`. Pull requests should describe behavior changes, list verification commands and their results, link relevant issues, and include example API or snapshot changes when interfaces change. Do not include credentials or sensitive host evidence.
