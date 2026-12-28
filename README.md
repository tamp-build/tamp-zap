# Tamp.Zap

Tamp wrappers for the **ZAP** DAST scanner — dynamic application security testing against a deployed target, emitting SARIF straight into the Tamp security pipeline. A Tamp satellite.

| | |
|---|---|
| **Wrapped tool** | [ZAP](https://www.zaproxy.org/) (Zed Attack Proxy) |
| **Tool license** | Apache-2.0 |
| **This package** | MIT |
| **Platform** | Any OS with Docker (default), or any OS with a JRE 17+ and a local `zap.sh` |
| **Target frameworks** | net10.0 · net11.0 |
| **SARIF** | Native — no converter step |

> **Naming.** ZAP left OWASP in September 2023 (moving to the Linux Foundation's Software Security Project); in September 2024 the core maintainers joined Checkmarx and it was rebranded *ZAP by Checkmarx*. It remains open source under Apache-2.0. If a contract or policy document says "OWASP ZAP", that's this tool — worth reconciling explicitly in compliance paperwork.

## Why the Automation Framework is the primary verb

ZAP's packaged scripts (`zap-baseline.py`, `zap-full-scan.py`, `zap-api-scan.py`) are the better-known entry point, but they hardcode report handling and can't express an authentication context.

A real application has **more than one auth surface** — anonymous routes, a token-authenticated API, a session-authenticated UI. A single packaged scan only ever sees the first, which is how teams end up with a green DAST scan that never got past the login page.

The Automation Framework composes contexts, authentication, spec import, spidering, active scanning, and reporting as jobs in one declarative plan. `Tamp.Zap` drives that, and ships a plan generator so you don't hand-author the schema.

## Install

```bash
dotnet add package Tamp.Zap
```

Requires Docker on the runner (default mode). No JRE needed — the official image bundles one.

## Quick start

```csharp
using Tamp.Zap;

Target SecurityScanZap => _ => _
    .Description("ZAP DAST scan against the deployed app; SARIF for the security pipeline.")
    .Executes(() =>
    {
        var workDir = SecurityArtifactsDir;
        var plan = ZapAutomationPlan.Write(
            workDir / "zap-anon.yaml",
            ZapAutomationPlan.Anonymous(TargetUrl, "zap-anon.sarif"));

        var scan = Zap.Automation(s => s
            .SetWorkDirectory(workDir)
            .SetPlanFile(plan));

        var rc = ProcessRunner.Execute(scan, Console.Out, Console.Error);
        if (rc != 0) throw new Exception($"zap exited with {rc}");
    });
```

## The three profiles

`ZapAutomationPlan` generates a plan per auth surface:

| Profile | Credentials | Jobs | Safe against shared environments |
|---|---|---|---|
| `Anonymous(target)` | none | spider → passive | **Yes** — no active scan |
| `Api(target, spec)` / `GraphQl(target, endpoint)` | bearer token | credential script → openapi/graphql → activeScan | No |
| `Spa(target)` | session cookie | credential script → spider → spiderAjax → activeScan | No |

`Anonymous` is the one to start with. Its job isn't finding injection — it's asserting that **nothing outside your intended public allow-list answers without credentials**. Cheap, fast, safe anywhere, and it catches broken-access-control regressions that unit tests never will.

`Api` takes the OpenAPI definition as a URL or as a file under `WorkDirectory` (a relative path is resolved against the plan file). Requests go to `target`, whatever server the definition names. `GraphQl` takes the endpoint URL and reads the schema by introspection, or from `schemaUrl` / `schemaFile` if you give one.

`Spa` runs the AJAX spider because a client-routed front end is invisible to the classic spider — it only ever sees the shell.

> **Active scanning writes.** `Active`, `Api`, `GraphQl` and `Spa` submit forms and fuzz parameters. They *will* create, modify, and delete data through every endpoint they reach. Point them at disposable environments only.

## Secrets never go in the plan file

Plan files are build artifacts — they get archived, sometimes committed. So a plan holds only the *name* of an environment variable. A small ZAP HTTP Sender script in the plan reads the variable inside ZAP and adds the credential to every request to the target:

```csharp
var plan = ZapAutomationPlan.Write(
    workDir / "zap-api.yaml",
    ZapAutomationPlan.Api(ApiUrl, $"{ApiUrl}/openapi/v1.json"));

var scan = Zap.Automation(s => s
    .SetWorkDirectory(workDir)
    .SetPlanFile(plan)
    // Forwarded as `docker run -e ZAP_AUTH_TOKEN` — name only, so the value
    // stays out of the plan file AND out of the OS process table. ApiToken is a
    // Tamp Secret, which Tamp also redacts from the build's output. Leave the
    // second argument out to inherit the value from the runner's environment.
    .SetSecretEnvironmentVariable(ZapAutomationPlan.DefaultTokenEnvVar, ApiToken));
```

- `Api` and `GraphQl` send `Authorization: Bearer <value>`; the variable holds the token alone. `Spa` sends the cookie `<cookieName>=<value>` and keeps the request's other cookies; the variable holds the cookie's value alone. If the target itself sets a cookie of that name during the scan, a few of ZAP's requests carry the target's value instead.
- The credential goes only to the target's own scheme, host and port, not to other sites a page or an API definition refers to.
- If the variable is missing or empty inside ZAP, the plan fails before it scans anything.
- The scan credential is replaced with `********` in the reports the plan writes. ZAP writes its report inside the container first; a script in the plan removes the credential and then puts the report in `WorkDirectory`. If that fails, the plan fails and no report is written. This covers the plans `ZapAutomationPlan` generates, not a report job you add yourself.
- **Give a `Spa` scan a time limit of your own.** After the plan has succeeded and the report is written, ZAP 2.17.1 took between 7 and 70 seconds to exit in our runs, and in one run of five it did not exit at all. Use the CI job's timeout, or stop the container when the report is there.

In a plan you write yourself, do not put `${VAR}` in a `replacer` rule: ZAP expands variables only in some fields (URLs, context paths, user credentials), and sends that text literally.

## Host-to-container path translation

In Docker mode ZAP sees a container filesystem, not yours. Every path you pass is a **host** path; `WorkDirectory` is mounted at `/zap/wrk` and paths beneath it are rewritten automatically.

Passing a path *outside* `WorkDirectory` throws immediately with an explanation, rather than producing a plan that dies inside the container with a bare "file not found".

```csharp
.SetWorkDirectory(@"C:\repo\artifacts\security")   // mounted at /zap/wrk
.SetPlanFile(@"C:\repo\artifacts\security\plans\anon.yaml")
// ZAP receives: /zap/wrk/plans/anon.yaml
```

## Reaching a target on the runner's own localhost

| Host OS | Approach |
|---|---|
| Linux | `.SetNetworkMode("host")`, then target `http://localhost:5080` |
| Windows / macOS | leave the default bridge, target `http://host.docker.internal:5080` |

`--network host` does not behave the same way on Docker Desktop, so the bridge + `host.docker.internal` is the portable choice there.

## Packaged scans

Still available for quick adoption:

```csharp
var scan = Zap.PackagedScan(s => s
    .SetWorkDirectory(workDir)
    .SetKind(ZapPackagedScanKind.Baseline)
    .SetTarget("https://app.example.com")
    .SetJsonReportFile(workDir / "zap.json"));
```

A report may go in a subdirectory of `WorkDirectory`, but that directory must exist: ZAP does not create it.

**Exit codes differ from the Automation Framework.** Packaged scans return `0` clean, `1` when a FAIL rule tripped, `2` on warnings, `3` when the scan itself failed — so treat `0`/`1`/`2` as "the scan ran" and fail the target only on `3`. An Automation Framework run returns `0` when the plan completes; non-zero means the plan failed, not that findings exist. Findings live in the report either way.

## Local ZAP instead of Docker

```csharp
.SetRunMode(ZapRunMode.Local)
.SetZapCommand("/opt/zap/zap.sh")   // omit to resolve zap.sh off PATH
```

Requires a JRE 17+ on the runner. No path translation is applied — ZAP sees the real filesystem.

## Images

Default is `ghcr.io/zaproxy/zaproxy:stable`. The Docker Hub mirror `zaproxy/zap-stable` is interchangeable, and `weekly` / `nightly` / `bare` tags exist on both. The legacy `owasp/zap2docker-*` names are retired.

The `bare` image omits the packaged scan scripts — fine for `Zap.Automation`, not for `Zap.PackagedScan`.

## SARIF output

ZAP's reports add-on ships a `sarif-json` template, so no conversion step is needed. The SARIF carries the full DAST payload: `webRequest` / `webResponse`, the attack payload under `properties`, evidence snippets, and CWE taxonomy mappings.

**Handle scan reports as data from the target.** They contain whole requests and responses: URLs, headers, the target's own cookies and `Set-Cookie` values (including any session it issued during the scan), and response bodies. Only the scan credential itself is removed. Store and share reports accordingly.

If the report job reports an unknown template, the image's reports add-on predates SARIF support — update the add-on or move to a current `:stable`.

## License

MIT. See [LICENSE](LICENSE). ZAP itself is Apache-2.0 and is not redistributed by this package.
