namespace Tamp.Zap.Tests;

public class ZapAutomationPlanTests
{
    private const string Target = "https://app.example.test";

    // ------------------------------------------------------------------
    // Shared shape
    // ------------------------------------------------------------------

    [Fact]
    public void Every_profile_emits_a_sarif_report_job()
    {
        foreach (var yaml in AllProfiles())
        {
            Assert.Contains("type: report", yaml, StringComparison.Ordinal);
            Assert.Contains($"template: {ZapAutomationPlan.SarifTemplate}", yaml, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Every_profile_anchors_the_context_to_the_target()
    {
        foreach (var yaml in AllProfiles())
        {
            Assert.Contains(Target, yaml, StringComparison.Ordinal);
            // includePaths keeps an active scan from wandering off-site.
            Assert.Contains("includePaths:", yaml, StringComparison.Ordinal);
            Assert.Contains($"\"{Target}.*\"", yaml, StringComparison.Ordinal);
        }
    }

    // ------------------------------------------------------------------
    // Anonymous — must stay non-invasive
    // ------------------------------------------------------------------

    [Fact]
    public void Anonymous_profile_never_active_scans()
    {
        var yaml = ZapAutomationPlan.Anonymous(Target);

        // This is the profile that's safe to point at a shared environment.
        // If an activeScan job ever appears here, that guarantee is gone.
        Assert.DoesNotContain("activeScan", yaml, StringComparison.Ordinal);
        Assert.Contains("type: spider", yaml, StringComparison.Ordinal);
        Assert.Contains("passiveScan-wait", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Anonymous_profile_carries_no_credentials()
    {
        var yaml = ZapAutomationPlan.Anonymous(Target);

        Assert.DoesNotContain("replacer", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("Authorization", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("Cookie", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Anonymous_spider_budget_is_configurable()
    {
        Assert.Contains("maxDuration: 7", ZapAutomationPlan.Anonymous(Target, spiderMinutes: 7), StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------
    // Active (unauthenticated)
    // ------------------------------------------------------------------

    [Fact]
    public void Active_profile_spiders_both_ways_then_active_scans()
    {
        var yaml = ZapAutomationPlan.Active(Target);

        Assert.Contains("type: spider", yaml, StringComparison.Ordinal);
        Assert.Contains("type: spiderAjax", yaml, StringComparison.Ordinal);
        Assert.Contains("type: activeScan", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Active_profile_carries_no_credentials()
    {
        // The point of this profile is the UNAUTHENTICATED surface. A stray
        // replacer rule would silently change what is being measured.
        var yaml = ZapAutomationPlan.Active(Target);

        Assert.DoesNotContain("replacer", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("Authorization", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("Cookie", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Active_profile_budgets_are_configurable()
    {
        var yaml = ZapAutomationPlan.Active(Target, spiderMinutes: 3, ajaxMinutes: 9, maxScanMinutes: 25);

        Assert.Contains("maxDuration: 3", yaml, StringComparison.Ordinal);
        Assert.Contains("maxDuration: 9", yaml, StringComparison.Ordinal);
        Assert.Contains("maxScanDurationInMins: 25", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Active_profile_honours_exclusions()
    {
        Assert.Contains("excludePaths:",
            ZapAutomationPlan.Active(Target, excludePaths: ZapAutomationPlan.DefaultAssetExcludes),
            StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------
    // API
    // ------------------------------------------------------------------

    [Fact]
    public void Api_profile_imports_the_spec_and_active_scans()
    {
        var yaml = ZapAutomationPlan.Api(Target, $"{Target}/openapi/v1.json");

        // openapi has no `endpoint`: with neither apiUrl nor apiFile it imports nothing (#22).
        Assert.Equal(
            ["context: api", $"apiUrl: \"{Target}/openapi/v1.json\"", $"targetUrl: \"{Target}\""],
            Parameters(yaml, "openapi"));
        Assert.Contains("type: activeScan", yaml, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://x.test/v1.json", "apiUrl")]
    [InlineData("HTTP://x.test/v1.json", "apiUrl")]
    [InlineData("${SPEC_URL}", "apiUrl")]
    [InlineData("/zap/wrk/spec.json", "apiFile")]
    [InlineData("specs/v1.yaml", "apiFile")]
    public void Api_profile_names_the_definition_by_what_it_is(string definition, string key)
    {
        var parameters = Parameters(ZapAutomationPlan.Api(Target, definition), "openapi");

        Assert.Contains($"{key}: \"{definition}\"", parameters);
        Assert.Single(parameters, p => p.StartsWith("api", StringComparison.Ordinal));
    }

    [Fact]
    public void Api_profile_target_url_has_no_trailing_slash()
    {
        // ZAP reads "/" as a path and drops the definition's own base path.
        Assert.Contains($"targetUrl: \"{Target}\"", Parameters(ZapAutomationPlan.Api(Target + "/", "spec.json"), "openapi"));
    }

    [Fact]
    public void Api_profile_can_import_graphql_instead()
    {
        var yaml = ZapAutomationPlan.Api(Target, $"{Target}/graphql", graphql: true);

        // graphql has no `context`; ZAP warns about it and exits 2 (#22).
        Assert.Equal([$"endpoint: \"{Target}/graphql\""], Parameters(yaml, "graphql"));
        Assert.DoesNotContain("type: openapi", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void GraphQl_profile_passes_the_schema_location()
    {
        var yaml = ZapAutomationPlan.GraphQl(Target, $"{Target}/graphql", schemaUrl: $"{Target}/schema", schemaFile: "s.graphql");

        Assert.Equal(
            [$"endpoint: \"{Target}/graphql\"", $"schemaUrl: \"{Target}/schema\"", "schemaFile: \"s.graphql\""],
            Parameters(yaml, "graphql"));
        Assert.Contains("type: activeScan", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Credential_profiles_do_not_use_a_replacer_rule()
    {
        foreach (var yaml in CredentialProfiles())
        {
            // ZAP rejects matchType request_header (#20) and sends ${VAR} in a rule literally (#21).
            Assert.DoesNotContain("replacer", yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("request_header", yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("${", yaml, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Credential_profiles_check_the_variable_and_install_the_sender_before_any_request()
    {
        foreach (var yaml in CredentialProfiles())
        {
            Assert.Equal(
                ["add tamp-credential-check", "run tamp-credential-check", "add tamp-credential"],
                Jobs(yaml).Take(3));
            Assert.Contains("if (!credential || !credential.trim()) throw new Error(", yaml, StringComparison.Ordinal);
            Assert.Contains("type: httpsender", yaml, StringComparison.Ordinal);
            // The credential is for the target only, never for a third-party host a page refers to.
            Assert.Contains("if (siteOf(headers.getURI()) !== target) return;", yaml, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Credential_profiles_publish_the_report_only_through_the_scrub_script()
    {
        foreach (var yaml in CredentialProfiles())
        {
            // The SARIF template writes each request's Cookie header as it was sent, so ZAP's own
            // file must not land in the work directory, and the scrub has to be the last thing run.
            Assert.Equal(["report", "add tamp-credential-scrub", "run tamp-credential-scrub"], Jobs(yaml).TakeLast(3));
            Assert.Single(Jobs(yaml), "report");
            Assert.Contains("reportDir: /tmp/tamp-zap-report", Parameters(yaml, "report"));
            Assert.Contains("var raw = Paths.get(\"/tmp/tamp-zap-report\");", yaml, StringComparison.Ordinal);
            Assert.Contains("Paths.get(\"/zap/wrk\").resolve(raw.relativize(file))", yaml, StringComparison.Ordinal);
            Assert.Contains("throw new Error(\"the credential is still in the report\")", yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("failureLevel", yaml, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_scrub_script_looks_for_the_variable_that_was_sent()
    {
        const string read = "getenv(\"MY_SECRET\")";
        foreach (var yaml in new[]
        {
            ZapAutomationPlan.Api(Target, "spec.json", tokenEnvVar: "MY_SECRET"),
            ZapAutomationPlan.GraphQl(Target, $"{Target}/graphql", tokenEnvVar: "MY_SECRET"),
            ZapAutomationPlan.Spa(Target, cookieEnvVar: "MY_SECRET"),
        })
        {
            Assert.Contains(read, yaml[yaml.IndexOf("name: tamp-credential-scrub", StringComparison.Ordinal)..], StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Profiles_without_a_credential_write_the_report_directly()
    {
        foreach (var yaml in new[] { ZapAutomationPlan.Anonymous(Target), ZapAutomationPlan.Active(Target) })
        {
            Assert.Contains("reportDir: /zap/wrk", Parameters(yaml, "report"));
            Assert.DoesNotContain("type: script", yaml, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Api_profile_names_the_token_variable_and_reads_it_inside_zap()
    {
        var yaml = ZapAutomationPlan.Api(Target, $"{Target}/openapi/v1.json", tokenEnvVar: "MY_TOKEN");

        // The whole point: the plan is a build artifact that may be committed
        // or archived, so it must reference the secret, never contain it.
        Assert.Contains("System.getenv(\"MY_TOKEN\")", yaml, StringComparison.Ordinal);
        Assert.Contains("headers.setHeader(\"Authorization\", \"Bearer \" + credential);", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Api_profile_defaults_to_the_conventional_token_var()
    {
        var yaml = ZapAutomationPlan.Api(Target, $"{Target}/openapi/v1.json");
        Assert.Contains($"System.getenv(\"{ZapAutomationPlan.DefaultTokenEnvVar}\")", yaml, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------
    // SPA
    // ------------------------------------------------------------------

    [Fact]
    public void Spa_profile_runs_the_ajax_spider()
    {
        var yaml = ZapAutomationPlan.Spa(Target);

        // A client-routed front end is invisible to the classic spider, so
        // this job is what makes the profile meaningful at all.
        Assert.Contains("type: spiderAjax", yaml, StringComparison.Ordinal);
        Assert.Contains("type: activeScan", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Spa_profile_names_the_cookie_variable_and_reads_it_inside_zap()
    {
        var yaml = ZapAutomationPlan.Spa(Target, cookieName: "tamp.findings.auth", cookieEnvVar: "MY_COOKIE");

        Assert.Contains("System.getenv(\"MY_COOKIE\")", yaml, StringComparison.Ordinal);
        Assert.Contains("var name = \"tamp.findings.auth\";", yaml, StringComparison.Ordinal);
        Assert.Contains("headers.setHeader(\"Cookie\", cookies.concat(name + \"=\" + credential)", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Spa_ajax_budget_is_configurable()
    {
        var yaml = ZapAutomationPlan.Spa(Target, ajaxMinutes: 11);
        Assert.Contains("maxDuration: 11", yaml, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------
    // Report naming + IO
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("zap-anon.sarif")]
    [InlineData("custom-name.sarif")]
    public void Report_file_name_is_honoured(string name)
    {
        Assert.Contains($"reportFile: \"{name}\"", ZapAutomationPlan.Anonymous(Target, name), StringComparison.Ordinal);
    }

    [Fact]
    public void Write_creates_the_parent_directory_and_returns_the_path()
    {
        var dir = AbsolutePath.CreateTempDirectory("tamp-zap-plan");
        var path = dir / "nested" / "plan.yaml";

        var returned = ZapAutomationPlan.Write(path, ZapAutomationPlan.Anonymous(Target));

        Assert.Equal(path.Value, returned.Value);
        Assert.True(File.Exists(path.Value));
        Assert.Contains("type: spider", File.ReadAllText(path.Value), StringComparison.Ordinal);
    }

    [Fact]
    public void Null_arguments_throw()
    {
        Assert.Throws<ArgumentNullException>(() => ZapAutomationPlan.Anonymous(null!));
        Assert.Throws<ArgumentNullException>(() => ZapAutomationPlan.Api(Target, null!));
        Assert.Throws<ArgumentNullException>(() => ZapAutomationPlan.GraphQl(Target, null!));
        Assert.Throws<ArgumentNullException>(() => ZapAutomationPlan.Spa(null!));
        Assert.Throws<ArgumentNullException>(() => ZapAutomationPlan.Write(null!, "x"));
    }

    [Fact]
    public void Quotes_in_values_are_escaped()
    {
        // Not untrusted input, but an unescaped quote would silently produce
        // a plan ZAP can't parse — a confusing failure a long way from here.
        var yaml = ZapAutomationPlan.Spa(Target, cookieName: "we\"ird");
        Assert.Contains("var name = \"we\\u0022ird\";", yaml, StringComparison.Ordinal);
        Assert.Contains("apiFile: \"we\\\"ird.json\"", ZapAutomationPlan.Api(Target, "we\"ird.json"), StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------
    // Exclusions
    // ------------------------------------------------------------------

    [Fact]
    public void No_exclude_paths_by_default()
    {
        Assert.DoesNotContain("excludePaths:", ZapAutomationPlan.Anonymous(Target), StringComparison.Ordinal);
    }

    [Fact]
    public void Exclude_paths_land_in_the_context()
    {
        var yaml = ZapAutomationPlan.Anonymous(Target, excludePaths: [".*/assets/.*", ".*/vendor/.*"]);

        Assert.Contains("excludePaths:", yaml, StringComparison.Ordinal);
        Assert.Contains("\".*/assets/.*\"", yaml, StringComparison.Ordinal);
        Assert.Contains("\".*/vendor/.*\"", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Blank_exclude_entries_are_dropped()
    {
        var yaml = ZapAutomationPlan.Anonymous(Target, excludePaths: ["", "   ", ".*/assets/.*"]);

        // Only the one real entry should appear under excludePaths.
        Assert.Contains("excludePaths:", yaml, StringComparison.Ordinal);
        Assert.Contains(".*/assets/.*", yaml, StringComparison.Ordinal);
        var excludeLines = yaml
            .Split(Environment.NewLine.ToCharArray(), StringSplitOptions.RemoveEmptyEntries)
            .SkipWhile(l => !l.Contains("excludePaths:", StringComparison.Ordinal))
            .Skip(1)
            .TakeWhile(l => l.TrimStart().StartsWith("- ", StringComparison.Ordinal))
            .ToList();
        Assert.Single(excludeLines);
    }

    [Fact]
    public void Api_and_spa_profiles_accept_exclusions_too()
    {
        Assert.Contains("excludePaths:",
            ZapAutomationPlan.Api(Target, $"{Target}/openapi/v1.json", excludePaths: [".*/assets/.*"]),
            StringComparison.Ordinal);
        Assert.Contains("excludePaths:",
            ZapAutomationPlan.Spa(Target, excludePaths: [".*/assets/.*"]),
            StringComparison.Ordinal);
    }

    [Theory]
    // Observed verbatim in a real ZAP scan of a Vite-built SPA — the whole
    // reason these defaults exist. The hash changes every build, so a finding
    // here is a brand-new finding on every deploy and can never be triaged.
    [InlineData("https://app.test/assets/index-BKzcn7lZ.css")]
    [InlineData("https://app.test/assets/index-olIdiVA-.js")]
    [InlineData("https://app.test/static/main.a1b2c3d4e5.js")]
    [InlineData("https://app.test/build/chunk-Q7R8S9T0.map")]
    public void Default_asset_excludes_match_fingerprinted_bundles(string url)
    {
        Assert.Contains(ZapAutomationPlan.DefaultAssetExcludes,
            p => System.Text.RegularExpressions.Regex.IsMatch(url, p));
    }

    [Theory]
    // Real routes from the same scan that must stay in scope — these are where
    // the actionable findings live.
    [InlineData("https://app.test/")]
    [InlineData("https://app.test/robots.txt")]
    [InlineData("https://app.test/sitemap.xml")]
    [InlineData("https://app.test/openapi/v1.json")]
    [InlineData("https://app.test/api/projects")]
    public void Default_asset_excludes_do_not_swallow_real_routes(string url)
    {
        Assert.DoesNotContain(ZapAutomationPlan.DefaultAssetExcludes,
            p => System.Text.RegularExpressions.Regex.IsMatch(url, p));
    }

    // ------------------------------------------------------------------
    // On-disk report name
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("zap.sarif", "zap.sarif.json")]
    [InlineData("report", "report.json")]
    [InlineData("zap.sarif.json", "zap.sarif.json")]
    [InlineData("ZAP.SARIF.JSON", "ZAP.SARIF.JSON")]
    public void Sarif_report_resolves_to_the_name_zap_actually_writes(string configured, string onDisk)
    {
        // ZAP appends the template extension when the configured name lacks
        // it. Verified against ZAP 2.17.0: reportFile "zap.sarif" produced
        // "zap.sarif.json". A caller looking for the configured name finds
        // nothing and silently ingests an empty scan.
        Assert.Equal(onDisk, ZapAutomationPlan.SarifReportFileOnDisk(configured));
    }

    [Fact]
    public void Sarif_report_name_rejects_null()
        => Assert.Throws<ArgumentNullException>(() => ZapAutomationPlan.SarifReportFileOnDisk(null!));

    private static List<string> Lines(string yaml) =>
        [.. yaml.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0)];

    /// <summary>The plan's jobs in order: the type, or for a script job its action and script name.</summary>
    private static List<string> Jobs(string yaml)
    {
        var jobs = new List<string>();
        foreach (var line in Lines(yaml))
        {
            if (line.StartsWith("- type: ", StringComparison.Ordinal)) jobs.Add(line[8..]);
            else if (jobs.LastOrDefault() == "script" && line.StartsWith("action: ", StringComparison.Ordinal)) jobs[^1] = line[8..];
            else if (line.StartsWith("name: tamp-", StringComparison.Ordinal)) jobs[^1] += " " + line[6..];
        }

        return jobs;
    }

    /// <summary>The parameter lines of the one job of this type.</summary>
    private static List<string> Parameters(string yaml, string jobType) =>
        [.. Lines(yaml)
            .SkipWhile(l => l != $"- type: {jobType}")
            .Skip(2)
            .TakeWhile(l => !l.StartsWith("- type: ", StringComparison.Ordinal))];

    private static IEnumerable<string> CredentialProfiles() =>
    [
        ZapAutomationPlan.Api(Target, $"{Target}/openapi/v1.json"),
        ZapAutomationPlan.Api(Target, $"{Target}/graphql", graphql: true),
        ZapAutomationPlan.GraphQl(Target, $"{Target}/graphql", schemaFile: "s.graphql"),
        ZapAutomationPlan.Spa(Target),
    ];

    private static IEnumerable<string> AllProfiles() =>
    [
        ZapAutomationPlan.Anonymous(Target),
        ZapAutomationPlan.Active(Target),
        ZapAutomationPlan.Api(Target, $"{Target}/openapi/v1.json"),
        ZapAutomationPlan.Spa(Target),
    ];
}
