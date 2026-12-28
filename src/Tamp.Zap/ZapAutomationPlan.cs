using System.Text;
using System.Text.Json;

namespace Tamp.Zap;

/// <summary>
/// Generates ZAP Automation Framework plan YAML for the scan profiles adopters
/// actually run in CI, so nobody has to hand-author the schema.
/// </summary>
/// <remarks>
/// <para>
/// <strong>Why this isn't a CommandPlan verb.</strong> The Tamp creed is one wrapper
/// per CLI tool; <see cref="Zap"/>'s verbs emit <c>CommandPlan</c>s that shell out.
/// This helper only writes a file — no external tool involved — so it lives beside
/// the verbs rather than on the facade. Same split as <c>Tamp.AxeCore</c>'s SARIF
/// annotator.
/// </para>
/// <para>
/// <strong>Three profiles, because there are three auth surfaces.</strong> A typical
/// app exposes anonymous routes, a token-authenticated API, and a session-authenticated
/// UI. One scan can't cover all three, and conflating them produces a scan that
/// silently only ever sees the login page.
/// </para>
/// <list type="bullet">
///   <item><see cref="Anonymous"/> — no credentials. Asserts that nothing outside the
///   intended public allow-list answers. Passive only, so it's safe anywhere.</item>
///   <item><see cref="Api"/> — imports an OpenAPI/GraphQL definition and active-scans
///   it with a bearer token added to every request to the target. <see cref="GraphQl"/> is
///   the same scan with a separate GraphQL schema location.</item>
///   <item><see cref="Spa"/> — AJAX-spiders a JS front end with a session cookie, then
///   active-scans. The classic spider can't discover client-routed pages.</item>
/// </list>
/// <para>
/// <strong>Secrets never go in the file.</strong> Token and cookie profiles name an
/// environment variable. A small ZAP HTTP Sender script in the plan reads it inside ZAP
/// and adds the credential to each request for the target's own scheme, host and port;
/// requests to any other site do not get it. (ZAP does not expand <c>${VAR}</c> in
/// replacer rules, so a placeholder there would be sent literally.)
/// Pair with <c>SetSecretEnvironmentVariable</c> so the value is forwarded by
/// name and stays out of both the plan file and the OS process table. If the variable
/// is missing or empty in ZAP's environment, the plan fails before it scans anything.
/// </para>
/// <para>
/// <strong>Nor in the report.</strong> ZAP's SARIF holds whole requests and responses. In the
/// credential profiles ZAP writes it to a private directory first; the plan then replaces the
/// credential with <c>********</c> and only then puts the report in the work directory. If that
/// fails, the plan fails and there is no report. Everything else the target sent or was sent,
/// its other cookies included, stays in the report.
/// </para>
/// <para>
/// <strong>Active scanning writes.</strong> <see cref="Api"/>, <see cref="GraphQl"/> and <see cref="Spa"/>
/// submit forms and fuzz parameters — they WILL create, modify, and delete data through
/// whatever endpoints they reach. Point them at disposable environments only.
/// </para>
/// </remarks>
public static class ZapAutomationPlan
{
    /// <summary>Report template id for SARIF 2.1.0 output (reports add-on).</summary>
    public const string SarifTemplate = "sarif-json";

    /// <summary>
    /// The filename ZAP actually writes for a given <c>reportFile</c> under the
    /// <see cref="SarifTemplate"/> template.
    /// </summary>
    /// <remarks>
    /// ZAP's report job appends the template's extension when the configured
    /// name doesn't already carry it — ask for <c>zap.sarif</c> and you get
    /// <c>zap.sarif.json</c> on disk. Verified against ZAP 2.17.0. Callers that
    /// go looking for the report by the name they configured find nothing, so
    /// resolve the on-disk name through this rather than assuming.
    /// </remarks>
    public static string SarifReportFileOnDisk(string reportFile)
    {
        ArgumentNullException.ThrowIfNull(reportFile);
        return reportFile.EndsWith(".json", StringComparison.OrdinalIgnoreCase)
            ? reportFile
            : reportFile + ".json";
    }

    /// <summary>
    /// Regexes covering the fingerprinted static assets that bundlers emit —
    /// Vite's <c>/assets/</c>, webpack's <c>/static/</c>, and hashed
    /// js/css/map files wherever they land.
    /// </summary>
    /// <remarks>
    /// Worth excluding for a reason beyond noise: the filename changes on every
    /// build, so a finding against one is a new finding every deploy. It can
    /// never be triaged, aged, or trended — it just churns. The underlying
    /// issue (a missing header, a caching directive) is nearly always reported
    /// against the document root as well, where it IS stable.
    /// </remarks>
    public static readonly IReadOnlyList<string> DefaultAssetExcludes =
    [
        @".*/assets/.*",
        @".*/static/.*",
        @".*\.[0-9a-fA-F]{8,}\.(js|css|map)$",
        @".*-[0-9a-zA-Z_-]{8,}\.(js|css|map)$",
    ];

    /// <summary>Conventional name of the environment variable holding a bearer token.</summary>
    public const string DefaultTokenEnvVar = "ZAP_AUTH_TOKEN";

    /// <summary>Conventional name of the environment variable holding a session cookie's value.</summary>
    public const string DefaultCookieEnvVar = "ZAP_SESSION_COOKIE";

    /// <summary>
    /// Anonymous profile — spider + passive rules, no credentials, no active scan.
    /// Safe to run against any environment.
    /// </summary>
    /// <param name="target">Base URL of the deployed app.</param>
    /// <param name="reportFile">SARIF report filename, relative to the plan's work dir.</param>
    /// <param name="spiderMinutes">Spider budget. Default 2.</param>
    /// <param name="excludePaths">
    /// Regexes for URLs the context should ignore. Fingerprinted static assets
    /// are the usual case: a bundler rewrites <c>/assets/index-A1b2C3.js</c> on
    /// every build, so findings against them get a new identity each deploy and
    /// can never age or trend. <see cref="DefaultAssetExcludes"/> covers the
    /// common layouts.
    /// </param>
    public static string Anonymous(
        string target,
        string reportFile = "zap-anon.sarif",
        int spiderMinutes = 2,
        IEnumerable<string>? excludePaths = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(reportFile);

        var sb = new StringBuilder();
        WriteEnv(sb, "anon", target, excludePaths);
        sb.AppendLine("jobs:");
        WriteSpider(sb, "anon", spiderMinutes);
        sb.AppendLine("  - type: passiveScan-wait");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      maxDuration: 5");
        WriteReport(sb, reportFile);
        return sb.ToString();
    }

    /// <summary>
    /// Active profile — spider, AJAX-spider, then a full active scan, with no
    /// credentials. The unauthenticated attack surface, which is the most
    /// common open-source DAST scenario and the one a public-facing app is
    /// judged on.
    /// </summary>
    /// <remarks>
    /// <strong>This writes.</strong> Active scan rules submit forms and fuzz
    /// every parameter they discover, so they create, modify and delete data
    /// through whatever endpoints answer. Disposable targets only — never point
    /// this at an environment whose data matters.
    /// </remarks>
    /// <param name="target">Base URL of the deployed app.</param>
    /// <param name="reportFile">SARIF report filename, relative to the plan's work dir.</param>
    /// <param name="spiderMinutes">Classic spider budget. Default 2.</param>
    /// <param name="ajaxMinutes">AJAX spider budget — needed for client-routed front ends. Default 5.</param>
    /// <param name="maxScanMinutes">Ceiling on the active scan. Default 60.</param>
    /// <param name="excludePaths">Regexes to keep out of the context. See <see cref="DefaultAssetExcludes"/>.</param>
    public static string Active(
        string target,
        string reportFile = "zap-active.sarif",
        int spiderMinutes = 2,
        int ajaxMinutes = 5,
        int maxScanMinutes = 60,
        IEnumerable<string>? excludePaths = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(reportFile);

        var sb = new StringBuilder();
        WriteEnv(sb, "active", target, excludePaths);
        sb.AppendLine("jobs:");
        WriteSpider(sb, "active", spiderMinutes);
        sb.AppendLine("  - type: spiderAjax");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      context: active");
        sb.AppendLine("      browserId: firefox-headless");
        sb.AppendLine($"      maxDuration: {ajaxMinutes}");
        sb.AppendLine("  - type: passiveScan-wait");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      maxDuration: 5");
        sb.AppendLine("  - type: activeScan");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      context: active");
        sb.AppendLine("      maxRuleDurationInMins: 5");
        sb.AppendLine($"      maxScanDurationInMins: {maxScanMinutes}");
        WriteReport(sb, reportFile);
        return sb.ToString();
    }

    /// <summary>
    /// API profile — import an API definition, then active-scan it with a bearer
    /// token added to every request to the target.
    /// </summary>
    /// <param name="target">
    /// Base URL of the API. OpenAPI requests are sent here, whatever server the definition names;
    /// if this URL has no path, the path of the definition's server is kept.
    /// </param>
    /// <param name="apiDefinitionUrl">
    /// OpenAPI: the definition's <c>http(s)</c> URL, or its path as ZAP sees it (a relative path is
    /// resolved against the plan file). With <paramref name="graphql"/>: the GraphQL
    /// <em>endpoint</em> URL, whose schema ZAP reads by introspection. To give a schema location,
    /// use <see cref="GraphQl"/>.
    /// </param>
    /// <param name="reportFile">SARIF report filename, relative to the plan's work dir.</param>
    /// <param name="tokenEnvVar">
    /// Environment variable holding the bearer token, without the <c>Bearer</c> prefix. ZAP reads
    /// it at run time — the value is never written to the plan.
    /// </param>
    /// <param name="graphql">True to import as GraphQL rather than OpenAPI.</param>
    /// <param name="excludePaths">URL path globs to exclude from the scan. Optional.</param>
    public static string Api(
        string target,
        string apiDefinitionUrl,
        string reportFile = "zap-api.sarif",
        string tokenEnvVar = DefaultTokenEnvVar,
        bool graphql = false,
        IEnumerable<string>? excludePaths = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(apiDefinitionUrl);
        ArgumentNullException.ThrowIfNull(reportFile);
        ArgumentNullException.ThrowIfNull(tokenEnvVar);

        if (graphql)
            return GraphQl(target, apiDefinitionUrl, reportFile: reportFile, tokenEnvVar: tokenEnvVar, excludePaths: excludePaths);

        var sb = new StringBuilder();
        WriteApiStart(sb, target, tokenEnvVar, reportFile, excludePaths);
        sb.AppendLine("  - type: openapi");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      context: api");
        sb.AppendLine($"      {(IsUrl(apiDefinitionUrl) ? "apiUrl" : "apiFile")}: \"{Escape(apiDefinitionUrl)}\"");
        // Without this ZAP calls the server the definition names, which can be another
        // environment, and rejects a definition file that names none. No trailing slash:
        // ZAP would take it as a path and drop the definition's own.
        sb.AppendLine($"      targetUrl: \"{Escape(target.TrimEnd('/'))}\"");
        WriteApiEnd(sb, tokenEnvVar, reportFile);
        return sb.ToString();
    }

    /// <summary>
    /// GraphQL profile — import a GraphQL schema, then active-scan the endpoint with a bearer
    /// token added to every request to the target.
    /// </summary>
    /// <param name="target">Base URL of the API.</param>
    /// <param name="endpointUrl">URL of the GraphQL endpoint.</param>
    /// <param name="schemaUrl">URL of the schema. Omit both schema arguments to use introspection on the endpoint.</param>
    /// <param name="schemaFile">
    /// Path of a schema file as ZAP sees it; a relative path is resolved against the plan file.
    /// ZAP uses it in preference to <paramref name="schemaUrl"/>.
    /// </param>
    /// <param name="reportFile">SARIF report filename, relative to the plan's work dir.</param>
    /// <param name="tokenEnvVar">
    /// Environment variable holding the bearer token, without the <c>Bearer</c> prefix. ZAP reads
    /// it at run time — the value is never written to the plan.
    /// </param>
    /// <param name="excludePaths">Regexes to keep out of the context. Optional.</param>
    public static string GraphQl(
        string target,
        string endpointUrl,
        string? schemaUrl = null,
        string? schemaFile = null,
        string reportFile = "zap-api.sarif",
        string tokenEnvVar = DefaultTokenEnvVar,
        IEnumerable<string>? excludePaths = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(endpointUrl);
        ArgumentNullException.ThrowIfNull(reportFile);
        ArgumentNullException.ThrowIfNull(tokenEnvVar);

        var sb = new StringBuilder();
        WriteApiStart(sb, target, tokenEnvVar, reportFile, excludePaths);
        sb.AppendLine("  - type: graphql");
        sb.AppendLine("    parameters:");
        sb.AppendLine($"      endpoint: \"{Escape(endpointUrl)}\"");
        if (!string.IsNullOrEmpty(schemaUrl)) sb.AppendLine($"      schemaUrl: \"{Escape(schemaUrl)}\"");
        if (!string.IsNullOrEmpty(schemaFile)) sb.AppendLine($"      schemaFile: \"{Escape(schemaFile)}\"");
        WriteApiEnd(sb, tokenEnvVar, reportFile);
        return sb.ToString();
    }

    private static void WriteApiStart(
        StringBuilder sb, string target, string tokenEnvVar, string reportFile, IEnumerable<string>? excludePaths)
    {
        WriteEnv(sb, "api", target, excludePaths);
        sb.AppendLine("jobs:");
        // Before the import, so the token rides on the spec fetch as well as on each scanned request.
        WriteCredentialScripts(sb, target, tokenEnvVar, reportFile,
        [
            "headers.setHeader(\"Authorization\", \"Bearer \" + credential);",
        ]);
    }

    private static void WriteApiEnd(StringBuilder sb, string tokenEnvVar, string reportFile)
    {
        sb.AppendLine("  - type: activeScan");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      context: api");
        sb.AppendLine("      maxRuleDurationInMins: 5");
        sb.AppendLine("      maxScanDurationInMins: 60");
        WriteScrubbedReport(sb, tokenEnvVar, reportFile);
    }

    // A value starting with a variable is taken as a URL: ZAP expands ${VAR} in apiUrl.
    private static bool IsUrl(string value) =>
        value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
        || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
        || value.StartsWith("${", StringComparison.Ordinal);

    /// <summary>
    /// SPA profile — AJAX-spider a JavaScript front end with a session cookie, then
    /// active-scan what was discovered.
    /// </summary>
    /// <param name="target">Base URL of the SPA.</param>
    /// <param name="reportFile">SARIF report filename, relative to the plan's work dir.</param>
    /// <param name="cookieName">Session cookie name (e.g. the app's auth cookie).</param>
    /// <param name="cookieEnvVar">
    /// Environment variable holding the cookie's value, without its name. ZAP reads it at run
    /// time — the value is never written to the plan. Other cookies on a request are kept.
    /// </param>
    /// <param name="ajaxMinutes">AJAX spider budget. Default 5.</param>
    /// <param name="excludePaths">URL path globs to exclude from the scan. Optional.</param>
    public static string Spa(
        string target,
        string reportFile = "zap-spa.sarif",
        string cookieName = "session",
        string cookieEnvVar = DefaultCookieEnvVar,
        int ajaxMinutes = 5,
        IEnumerable<string>? excludePaths = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(reportFile);
        ArgumentNullException.ThrowIfNull(cookieName);
        ArgumentNullException.ThrowIfNull(cookieEnvVar);

        var sb = new StringBuilder();
        WriteEnv(sb, "spa", target, excludePaths);
        sb.AppendLine("jobs:");
        WriteCredentialScripts(sb, target, cookieEnvVar, reportFile,
        [
            $"var name = {JsString(cookieName)};",
            "var cookies = String(headers.getHeader(\"Cookie\") || \"\").split(\";\")",
            "  .map(function (c) { return c.trim(); })",
            "  .filter(function (c) { return c && c.split(\"=\")[0] !== name; });",
            "headers.setHeader(\"Cookie\", cookies.concat(name + \"=\" + credential).join(\"; \"));",
        ]);
        WriteSpider(sb, "spa", 2);
        // A React/Vue front end routes client-side; the classic spider only sees
        // the shell, so the AJAX spider is mandatory rather than optional here.
        sb.AppendLine("  - type: spiderAjax");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      context: spa");
        sb.AppendLine("      browserId: firefox-headless");
        sb.AppendLine($"      maxDuration: {ajaxMinutes}");
        sb.AppendLine("  - type: passiveScan-wait");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      maxDuration: 5");
        sb.AppendLine("  - type: activeScan");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      context: spa");
        sb.AppendLine("      maxRuleDurationInMins: 5");
        sb.AppendLine("      maxScanDurationInMins: 60");
        WriteScrubbedReport(sb, cookieEnvVar, reportFile);
        return sb.ToString();
    }

    /// <summary>
    /// Write a plan to disk, creating the parent directory if needed. Returns the
    /// path for chaining into <c>SetPlanFile</c>.
    /// </summary>
    public static AbsolutePath Write(AbsolutePath path, string planYaml)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(planYaml);
        path.EnsureParentDirectoryExists();
        File.WriteAllText(path.Value, planYaml);
        return path;
    }

    private static void WriteEnv(
        StringBuilder sb, string contextName, string target, IEnumerable<string>? excludePaths = null)
    {
        sb.AppendLine("env:");
        sb.AppendLine("  contexts:");
        sb.AppendLine($"    - name: {contextName}");
        sb.AppendLine("      urls:");
        sb.AppendLine($"        - \"{Escape(target)}\"");
        sb.AppendLine("      includePaths:");
        // Anchor the include to the target so the scan can't wander off-site.
        sb.AppendLine($"        - \"{Escape(target.TrimEnd('/'))}.*\"");
        var excludes = (excludePaths ?? []).Where(p => !string.IsNullOrWhiteSpace(p)).ToList();
        if (excludes.Count > 0)
        {
            sb.AppendLine("      excludePaths:");
            foreach (var p in excludes) sb.AppendLine($"        - \"{Escape(p)}\"");
        }
        sb.AppendLine("  parameters:");
        sb.AppendLine("    failOnError: true");
        sb.AppendLine("    progressToStdout: true");
    }

    /// <summary>
    /// Emit the jobs that put a credential on every request to the target: a check that stops the
    /// plan if ZAP was not given the variable, then the HTTP Sender script itself.
    /// </summary>
    /// <remarks>
    /// ZAP expands <c>${VAR}</c> only in the fields that ask for it, and replacer rules are not
    /// among them. A script reads the environment itself, so the value stays out of the plan.
    /// </remarks>
    private static void WriteCredentialScripts(
        StringBuilder sb, string target, string envVar, string reportFile, string[] apply)
    {
        // Scheme, host and port of a URL, without a default port. The target may itself hold
        // ${VAR}, which ZAP expands in the context's urls but not in a script.
        string[] prelude =
        [
            "var System = Java.type(\"java.lang.System\");",
            $"var credential = System.getenv({JsString(envVar)});",
            "function siteOf(url) {",
            "  var m = /^(https?):\\/\\/([^\\/?#]+)/i.exec(String(url));",
            "  if (!m) return null;",
            "  var scheme = m[1].toLowerCase();",
            "  return scheme + \"://\" + m[2].toLowerCase().replace(scheme === \"https\" ? /:443$/ : /:80$/, \"\");",
            "}",
            $"var target = siteOf({JsString(target)}.replace(/\\$\\{{([^}}]+)\\}}/g,",
            "  function (all, name) { return System.getenv(name) || all; }));",
        ];

        WriteAddScript(sb, "standalone", "tamp-credential-check",
        [
            .. prelude,
            $"if (!credential || !credential.trim()) throw new Error({JsString($"environment variable {envVar} is not set in ZAP's environment")});",
            "if (!target) throw new Error(\"the target is not an http(s) URL\");",
            // ZAP does not create the directory it writes a report to. Empty it, so that only
            // this run's report is published.
            .. ReportFiles,
            $"Files.createDirectories(raw.resolve({JsString(reportFile)}).getParent());",
            "Files.createDirectories(raw);",
            "reports().forEach(function (file) { Files.delete(file); });",
        ]);
        WriteRunScript(sb, "tamp-credential-check");
        WriteAddScript(sb, "httpsender", "tamp-credential",
        [
            .. prelude,
            "function sendingRequest(msg, initiator, helper) {",
            "  var headers = msg.getRequestHeader();",
            "  if (siteOf(headers.getURI()) !== target) return;",
            .. apply.Select(l => "  " + l),
            "}",
            "function responseReceived(msg, initiator, helper) {}",
        ]);
    }

    // Where ZAP writes the report of a scan that carried a credential: inside the container, not in
    // the mounted work directory.
    private const string RawReportDir = "/tmp/tamp-zap-report";

    private static readonly string[] ReportFiles =
    [
        "var Files = Java.type(\"java.nio.file.Files\");",
        "var Paths = Java.type(\"java.nio.file.Paths\");",
        $"var raw = Paths.get({JsString(RawReportDir)});",
        "function reports() {",
        "  return Java.from(Files.walk(raw).filter(function (p) { return Files.isRegularFile(p); }).toArray());",
        "}",
    ];

    /// <summary>
    /// Emit the report job of a scan that carried a credential, and the script that publishes the
    /// report to the work directory without it.
    /// </summary>
    /// <remarks>
    /// The script works on the parsed JSON, so the result is valid whatever the credential is. It
    /// finds the value also where the target sent it back in another spelling: percent-encoded, as
    /// an HTML entity, JSON-escaped, or in a body ZAP wrote as base64. A throw fails the plan, and
    /// the report has then not reached the work directory.
    /// </remarks>
    private static void WriteScrubbedReport(StringBuilder sb, string envVar, string reportFile)
    {
        WriteReport(sb, reportFile, RawReportDir);
        WriteAddScript(sb, "standalone", "tamp-credential-scrub",
        [
            .. ReportFiles,
            $"var credential = String(Java.type(\"java.lang.System\").getenv({JsString(envVar)})).trim();",
            .. """
               var entities = { "&": "amp", "<": "lt", ">": "gt", "\"": "quot", "'": "apos" };
               var pattern = new RegExp(Array.from(credential).map(function (c) {
                 var code = c.codePointAt(0), hex = code.toString(16);
                 var percent = code < 128 ? "%" + hex.padStart(2, "0") : encodeURIComponent(c);
                 return "(?:" + percent + "|&#0*" + code + ";|&#x0*" + hex + ";|\\\\+u" + hex.padStart(4, "0")
                   + (entities[c] ? "|&" + entities[c] + ";" : "")
                   + "|\\\\*" + c.replace(/[$.*+?^{}()|[\]\\\/-]/g, "\\$&") + ")";
               }).join(""), "gi");
               var Base64 = Java.type("java.util.Base64");
               var JavaString = Java.type("java.lang.String");
               function scrubText(text) { return text.replace(pattern, "********"); }
               function scrubBinary(text) {
                 var body;
                 try { body = String(new JavaString(Base64.getDecoder().decode(text), "ISO-8859-1")); }
                 catch (e) { return scrubText(text); }
                 var clean = scrubText(body);
                 return clean === body ? text : Base64.getEncoder().encodeToString(new JavaString(clean).getBytes("ISO-8859-1"));
               }
               function scrub(value, key) {
                 if (typeof value === "string") return key === "binary" ? scrubBinary(value) : scrubText(value);
                 if (Array.isArray(value)) return value.map(function (v) { return scrub(v); });
                 if (value === null || typeof value !== "object") return value;
                 var result = {};
                 Object.keys(value).forEach(function (k) { result[scrubText(k)] = scrub(value[k], k); });
                 return result;
               }
               function parse(file) {
                 // The parser's own message can quote the report.
                 try { return JSON.parse(Files.readString(file)); }
                 catch (e) { throw new Error("the report is not valid JSON, so the credential cannot be removed from it"); }
               }
               var files = reports();
               if (files.length === 0) throw new Error("ZAP wrote no report");
               files.forEach(function (file) {
                 try {
                   var clean = JSON.stringify(scrub(parse(file)), null, 2);
                   if (clean.indexOf(credential) >= 0) throw new Error("the credential is still in the report");
                   var published = Paths.get("/zap/wrk").resolve(raw.relativize(file));
                   Files.createDirectories(published.getParent());
                   Files.writeString(published, clean);
                   print("Report without the credential: " + published);
                 } finally {
                   Files.delete(file);
                 }
               });
               """.ReplaceLineEndings("\n").Split('\n'),
        ]);
        WriteRunScript(sb, "tamp-credential-scrub");
    }

    private static void WriteRunScript(StringBuilder sb, string name)
    {
        sb.AppendLine("  - type: script");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      action: run");
        sb.AppendLine("      type: standalone");
        sb.AppendLine($"      name: {name}");
    }

    private static void WriteAddScript(StringBuilder sb, string type, string name, IEnumerable<string> lines)
    {
        sb.AppendLine("  - type: script");
        sb.AppendLine("    parameters:");
        sb.AppendLine("      action: add");
        sb.AppendLine($"      type: {type}");
        sb.AppendLine("      engine: \"ECMAScript : Graal.js\"");
        sb.AppendLine($"      name: {name}");
        sb.AppendLine("      inline: |");
        foreach (var line in lines) sb.AppendLine("        " + line);
    }

    // A JSON string is a JavaScript string literal, and the default encoder leaves it ASCII on one line.
    private static string JsString(string value) => $"\"{JsonEncodedText.Encode(value)}\"";

    private static void WriteSpider(StringBuilder sb, string contextName, int minutes)
    {
        sb.AppendLine("  - type: spider");
        sb.AppendLine("    parameters:");
        sb.AppendLine($"      context: {contextName}");
        sb.AppendLine($"      maxDuration: {minutes}");
    }

    private static void WriteReport(StringBuilder sb, string reportFile, string reportDir = "/zap/wrk")
    {
        sb.AppendLine("  - type: report");
        sb.AppendLine("    parameters:");
        sb.AppendLine($"      template: {SarifTemplate}");
        sb.AppendLine($"      reportDir: {reportDir}");
        sb.AppendLine($"      reportFile: \"{Escape(reportFile)}\"");
    }

    // Minimal escaping for the double-quoted YAML scalars this builder emits.
    // Values here are URLs, cookie names, and filenames supplied by the adopter's
    // own build — not untrusted input — so backslash + quote is sufficient.
    private static string Escape(string value) =>
        value.Replace("\\", "\\\\").Replace("\"", "\\\"");
}
