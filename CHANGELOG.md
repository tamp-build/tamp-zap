# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning is [SemVer](https://semver.org/).

## [Unreleased]

## [0.4.0] - 2026-12-28 - Authenticated scans authenticate, and baseline reports are written

Everything below was run against `ghcr.io/zaproxy/zaproxy:stable` (ZAP 2.17.1), before and after.

### Fixed

- **`ZapAutomationPlan.Api` and `Spa` produced plans that ZAP refused to run** (#20). They used a replacer rule with `matchType: request_header`, which is not a ZAP value; ZAP exited 1 without sending a request. Everyone using either profile was affected.

- **The credential in those plans would have been sent as the literal text `${ZAP_AUTH_TOKEN}`** (#21), because ZAP does not expand variables in replacer rules. The plans no longer use one. They carry a small ZAP HTTP Sender script that reads the environment variable inside ZAP and adds the bearer token or the cookie.

  The scan credential is replaced with `********` in the reports the plan writes. If that cannot be done, the plan fails and writes no report.

  The credential now goes only to the target's own scheme, host and port, and `Spa` keeps a request's other cookies. If the variable is missing or empty in ZAP's environment, the plan fails before scanning, where it would otherwise have scanned only what answers without a login.

- **`Api` never imported an OpenAPI definition, and with `graphql: true` always ended with exit code 2** (#22). It gave `openapi` a parameter that job does not have (`endpoint`, now `apiUrl` or `apiFile`) and `graphql` one that it does not have (`context`, now gone). OpenAPI requests now go to `target` even when the definition names another server.

- **`Zap.PackagedScan` with `Kind = Baseline` wrote no JSON or HTML report** (#23): ZAP looked for `/zap/wrk/zap/wrk/zap.json`, and the scan's exit code did not show it. Report paths are now given relative to `/zap/wrk`. `Full` and `Api` scans wrote their reports before and still do.

### Added

- `SetSecretEnvironmentVariable(name, Secret)`: takes the value from a Tamp `Secret` instead of the runner's environment. It is still forwarded into the container by name only, and is registered on `CommandPlan.Secrets` so Tamp redacts it.
- `ZapAutomationPlan.GraphQl(...)`: the API profile for GraphQL with `schemaUrl` and `schemaFile`, for an endpoint that does not allow introspection.

### After upgrading

- Existing calls need no change: keep `SetSecretEnvironmentVariable("ZAP_AUTH_TOKEN")` (the token without `Bearer`) or `SetSecretEnvironmentVariable("ZAP_SESSION_COOKIE")` (the cookie's value without its name). Regenerate any plan file you saved or committed.
- **`Api` and `Spa` scans now really run, logged in, and active scanning writes.** Check that `target` is a disposable environment before the first run, and expect findings that were not there before.

## [0.3.0] - 2026-11-20 - .NET 11 in, .NET 8 and .NET 9 out

### Changed

- **Multi-targets `net10.0;net11.0`** instead of `net8.0;net9.0;net10.0` ([ADR 0015](https://github.com/tamp-build/tamp/blob/main/docs/adr/0015-target-framework-strategy.md)). .NET 11 shipped 2026-11-10 and .NET 8 and .NET 9 reached end of support the same day; the rule is to add a TFM the day a release ships and drop one the day Microsoft ends its support. `global.json` pins SDK 11.0.100.

  **If you target `net8.0` or `net9.0`, stay on the previous version** — this one carries no assets your project can resolve.

- **`Tamp.*` pinned to 1.21.0**, which carries a SARIF fix worth knowing about if this project's output is read as evidence: before 1.21.0, a SARIF result whose scanner omitted `level` was read as `none` — the least severe value — instead of the declared `warning`, on every runtime before net11 ([tamp#166](https://github.com/tamp-build/tamp/issues/166)).

- **Publishing moved to nuget.org trusted publishing (OIDC).** The `tamp_nuget_api_key` org secret expired 2026-11-01 along with every other pre-2026-08-17 nuget.org key. The publish job now mints a short-lived key from its own OIDC token, so there is no long-lived credential to rotate or leak.

## [0.2.1] — 2026-09-27

### Added

- Package now ships XML documentation files (`.xml`) alongside the assembly, so consumers get IntelliSense and API docs. (Mirrors [tamp-build/tamp#3](https://github.com/tamp-build/tamp/pull/50).)


## [0.2.0] - 2026-08-22

### Added

- `ZapAutomationPlan.Active(...)` — spider + AJAX spider + full active scan, **no credentials**.

### Notes

- The three original profiles covered anonymous-passive, token-authenticated-active and session-authenticated-active, and left out the most common open-source DAST scenario entirely: an unauthenticated active scan. That is the surface a public-facing app is actually judged on, and there was no way to express it.
- `Active` **writes**. Active scan rules submit forms and fuzz every parameter they find, so they create, modify and delete data through whatever endpoints answer. Disposable targets only. A test asserts the profile emits no `replacer` rule — a stray credential would silently change which surface is being measured.

## [0.1.2] - 2026-08-21

### Added

- `excludePaths` on all three plan profiles, and `ZapAutomationPlan.DefaultAssetExcludes` covering fingerprinted bundles (Vite `/assets/`, webpack `/static/`, hashed `js|css|map`).

### Notes

- Excluding fingerprinted assets matters for more than noise. A bundler rewrites `/assets/index-A1b2C3.js` on every build, so a finding against one is a **new** finding every deploy — it can never be triaged, aged, or trended, it only churns. The underlying issue (a missing header, a caching directive) is almost always reported against the document root too, where it is stable. Regexes are tested against filenames observed in a real scan of a Vite-built SPA, and against the real routes that must stay in scope.

## [0.1.1] - 2026-08-21

### Added

- `ZapAutomationPlan.SarifReportFileOnDisk(reportFile)` — resolves the filename ZAP actually writes.

### Notes

- ZAP's report job appends the template's extension when the configured name lacks it: `reportFile: zap.sarif` produces **`zap.sarif.json`** on disk. Verified against ZAP 2.17.0 running the `sarif-json` template. A caller that goes looking for the name it configured finds nothing — and if it doesn't check, silently ingests an empty scan. Resolve through the helper rather than assuming.

## [0.1.0] - 2026-08-21

Initial release. TAM-278.

### Added

- `Zap.Automation` — run a ZAP Automation Framework plan (`zap.sh -cmd -autorun`). The primary verb: one declarative plan covers contexts, authentication, spec import, spidering, active scanning, and reporting.
- `Zap.PackagedScan` — the packaged `zap-baseline.py` / `zap-full-scan.py` / `zap-api-scan.py` scripts, for quick adoption.
- `ZapAutomationPlan` — plan generator for the three auth surfaces a real app exposes: `Anonymous` (no credentials, passive only), `Api` (bearer token + OpenAPI/GraphQL import + active scan), `Spa` (session cookie + AJAX spider + active scan). Emits `${VAR}` placeholders so secrets stay out of the plan file.
- Docker run mode (default, `ghcr.io/zaproxy/zaproxy:stable`) with host-to-container path translation, and `Local` mode for a native `zap.sh` install.
- Secret forwarding by name (`docker run -e NAME`), keeping tokens and cookies out of both the plan file and the OS process table.

### Notes

- Requires Docker on the runner in the default mode; the image bundles a JRE, so no Java install is needed.
- Paths outside `WorkDirectory` throw at plan-build time rather than failing inside the container.
