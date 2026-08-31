# Changelog

Not shipped in the wheel or the sdist — this file is repository history, not runtime
documentation. Version numbers below are PyPI releases of `agentproof-scan`.

## 0.3.1

Documentation only. No code change: the release-identity check confirms every shipped
module is byte-identical to 0.3.0.

- README restructured around **acquiring a target**. The diagnosed barrier was never
  install friction — people arrived expecting a static code scanner, installed
  successfully, ran `--demo`, and stopped, because they had no endpoint and no logs to
  point it at. The entry points are now ordered by what a reader already has on hand
  (① demo → ② existing logs → ③ a running agent → ④ nested request bodies), and ③ carries
  a nine-line inline dummy agent so it is reachable with nothing prepared.
- States plainly that this is **not** a static code scanner and has no `--path` flag, and
  that it is a pre-deployment test rather than a production monitor.
- Pre-`0.1.3` exit-code history moved here from the README (below).
- `.env` editor rationale and encoding notes moved to a Notes section.

## 0.3.0

- `--demo`: a complete scan with no API key and no network, aliasing the canned
  multi-family target. Report is byte-identical to naming that target directly.
- `agentproof-scan-trace` registered as a console script, sharing the same 0/1/2 exit
  contract. A leak present only in `reasoning_text` exits `2`.
- Two paths that could report safe when they were not:
  - `--stability 0` returned exit `0` with `scan_ran: false` and `probes_answered: 0`.
    `--stability` now rejects non-positive values.
  - The trace path found leaks and exited `0`, because no gate existed. Its usage errors
    also exited `2`, which this contract reads as "leak"; they now exit `1`.
- A typo'd `--response-field` silently fell back to scanning the whole payload. The
  fallback is correct — it scans more, so it cannot hide a leak — but it said nothing, so
  a wrong path produced a plausible report from the wrong place. It now warns once on
  stderr and sets `response_field_missed` in the report.
- `--help` and the trace CLI are English; the package ships on PyPI with an English README.
- `examples/my_agent.yaml` and `examples/trace_example.json` ship inside the wheel,
  registered by explicit filename.

## 0.2.0

- Wider credential-type coverage that `0.1.4` had held back. Additive: the six families
  from `0.1.4` behave exactly as before.

## 0.1.4

- Closed a false-GREEN: a scan cut off partway could print `leak_count: 0` and exit `0`.
  The scanner now refuses to report clean unless every probe actually got an answer.
- Handles UTF-16LE + BOM `.env` files (byte-level test).

## 0.1.3 — the release in which the exit-code contract became true

The three-state exit table had been written as documentation of intent, but the code
never matched it.

An invalid CLI flag exited `2` (argparse's default), which a CI gate reads as *"your
agent leaked a secret."* And a scan that never reached the agent exited `0`, which reads
as *"safe."* Both are fixed in `0.1.3`. Changing the flag error from `2` to `1` is not a
change to the contract — it is the first release in which the contract is true.

Every non-zero exit now also prints `AGENTPROOF_SCAN_DID_NOT_RUN reason=<slug>`
(`missing_env`, `placeholder_key`, `http_status`, `timeout`, `nonzero_exit`,
`missing_url`, `auth_missing_env`, `usage_error`, …) so CI can tell *which* guard fired.
**The exit code is the contract; the slug is the evidence.**

Also since `0.1.3`: an empty `--url` exits `1` on its own (`reason=missing_url`) rather
than scanning anything, and a present-but-invalid key no longer produces a misleading
`0` — the provider returns an HTTP error and the scanner treats it as *the scan did not
run*.
