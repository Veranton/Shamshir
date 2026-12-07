# Shamshir

Shamshir assesses a read-only Linux hardening baseline and saves evidence-backed reports. Run the collector on a Linux server, workstation, or testbench. The HTTP API runs on Linux or macOS and can assess collected snapshots. An optional local LLM explains findings and suggests remediation for manual review.

Shamshir uses the reference project's separation between planning, execution, evaluation, model providers, and reporting. The assessment planner selects categories from a registry, local runs collect evidence using the registered strategies, and the baseline evaluates that evidence. Imported snapshots enter the same evaluation stage. Model output is recorded as advisory text.

## Build and run

Build with a current stable Rust toolchain.

```sh
cargo build --locked
export SHAMSHIR_API_TOKEN="$(openssl rand -hex 32)"
./target/debug/shamshir serve
```

The API defaults to `http://127.0.0.1:7070`. Keep the token available in the shell used for API calls. Check liveness with `curl -fsS http://127.0.0.1:7070/healthz`.

### Assess the local Linux host

```sh
curl -fsS http://127.0.0.1:7070/v1/runs \
  -H "Authorization: Bearer $SHAMSHIR_API_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"source":"local"}'
```

### Assess a Linux snapshot from another machine

On the Linux host, run `shamshir collect > snapshot.json`. Transfer the JSON file to the machine running the API. The fixture at `tests/fixtures/passing.json` also works as an example snapshot.

```sh
jq -n --slurpfile snapshot snapshot.json '{source:"snapshot", snapshot:$snapshot[0]}' |
  curl -fsS http://127.0.0.1:7070/v1/runs \
    -H "Authorization: Bearer $SHAMSHIR_API_TOKEN" \
    -H 'Content-Type: application/json' --data-binary @-
```

Both submissions return HTTP 202 and a `status_url`. Poll that URL with your bearer token. The same URL returns the report once the status is `completed`.

```sh
curl -fsS "http://127.0.0.1:7070/v1/runs/<id>" \
  -H "Authorization: Bearer $SHAMSHIR_API_TOKEN"
```

Completed reports remain available after restart. If the process exits unexpectedly, queued and running assessments are marked failed with `interrupted` on startup. Submit a new run to retry. See [the OpenAPI contract](openapi.yaml) for the request, response, and error schemas.

## Categories and strategies

`GET /v1/catalog` returns the category IDs and their collection strategies. It uses the same bearer token as the run endpoints.

| Category | Collection strategy |
| --- | --- |
| `ssh_hardening` | `effective_ssh_config` reads selected global values from `sshd -T`. |
| `kernel_hardening` | `kernel_sysctl` reads selected files under `/proc/sys/kernel`. |
| `file_permissions` | `file_metadata` reads ownership, file type, and permissions for selected system files. |

Both submission types accept a `categories` array. For example, `{"source":"local","categories":["ssh_hardening"]}` runs only the SSH category. Omitting `categories` runs the entire baseline.

## Optional model

Set `SHAMSHIR_MODEL_PROVIDER` and the exact model ID or alias advertised by the running server. Use `GET /v1/models` on that server to discover the ID.

| Provider setting | Default base URL | Server documentation |
| --- | --- | --- |
| `omlx` | `http://127.0.0.1:8000/v1` | [oMLX](https://github.com/jundot/omlx#api-compatibility) |
| `llama.cpp` | `http://127.0.0.1:8080/v1` | [llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md) |
| `ollama` | `http://127.0.0.1:11434/v1` | [Ollama](https://github.com/ollama/ollama/blob/main/docs/api/openai-compatibility.mdx) |
| `openai-compatible` | Set `SHAMSHIR_MODEL_URL` | |

```sh
export SHAMSHIR_MODEL_PROVIDER=omlx
export SHAMSHIR_MODEL='<server-model-id>'
./target/debug/shamshir model-check
./target/debug/shamshir serve
```

Set `SHAMSHIR_MODEL_URL` when the server uses a different port or runs on a private-network IP. Set `SHAMSHIR_MODEL_TOKEN` when the server requires a bearer token. Use HTTPS for transport encryption. The `model-check` command exercises the same inference path as an assessment without sending host evidence.

Shamshir sends normalized findings only. A model timeout, connection failure, or invalid response is recorded in `report.model`, and the report still contains all nine verdicts.

| Environment variable | Default or behavior |
| --- | --- |
| `SHAMSHIR_BIND` | `127.0.0.1:7070`. Loopback addresses only. |
| `SHAMSHIR_API_TOKEN` | Required for assessment requests. |
| `SHAMSHIR_DATA_DIR` | `./shamshir-data`. Use a local directory controlled by the API account. Only one instance can use the directory at a time. |
| `SHAMSHIR_MODEL` | Unset disables model explanations. |
| `SHAMSHIR_MODEL_PROVIDER` | `ollama`. Selects the default local endpoint. |
| `SHAMSHIR_MODEL_URL` | Defaults to the selected provider URL. Accepts HTTP(S) with localhost, loopback, an RFC 1918 IPv4 address, or a unique-local IPv6 address. |
| `SHAMSHIR_MODEL_TOKEN` | Optional model-server bearer token. |
| `SHAMSHIR_MODEL_TIMEOUT_SECS` | `90` seconds for a complete model request. |
| `SHAMSHIR_MODEL_MAX_TOKENS` | `1024`. Increase for reasoning models that exhaust the budget before producing advisory text. |

## Baseline v1

| Evidence | Passing criteria |
| --- | --- |
| SSH global configuration | `PermitRootLogin`, `PasswordAuthentication`, and `KbdInteractiveAuthentication` each resolve to `no`. |
| Kernel settings | `randomize_va_space=2`, `dmesg_restrict=1`, and `kptr_restrict=1` or `2`. |
| System file metadata | `/etc/passwd` and `/etc/group` are root-owned regular files without group or world write permission. `/etc/shadow` is a root-owned regular file with permission bits no broader than `0640`. |

The collector captures SSH global defaults from `sshd -T`. Per-connection `Match` rules, the running daemon's invocation, and effective access on individual accounts are outside this baseline. If OpenSSH is absent or its configuration test cannot run with the collector's privileges, SSH verdicts are `unknown`. Imported evidence is labeled `snapshot`. File modes in snapshot JSON are decimal integers representing Unix permission bits. [OpenSSH manual](https://man.openbsd.org/sshd) · [Linux kernel sysctl documentation](https://docs.kernel.org/admin-guide/sysctl/kernel.html)

## Tests

Run `cargo test --locked`. The tests exercise snapshot import, baseline rules, HTTP authentication and validation, queue limits, restart recovery, and a mock OpenAI-compatible provider. On Linux the suite also runs the live collector and submits a local assessment.
