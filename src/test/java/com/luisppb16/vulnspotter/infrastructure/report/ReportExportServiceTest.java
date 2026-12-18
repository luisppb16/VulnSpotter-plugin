/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.infrastructure.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.luisppb16.vulnspotter.application.service.TransitiveRemediationService;
import com.luisppb16.vulnspotter.application.service.VulnerabilityScannerService.ScanResult;
import com.luisppb16.vulnspotter.domain.model.OsvPackage;
import com.luisppb16.vulnspotter.domain.model.OsvVulnerability;
import com.luisppb16.vulnspotter.domain.model.ParentRemediation;
import com.luisppb16.vulnspotter.domain.model.VulnerabilitySource;
import com.luisppb16.vulnspotter.testsupport.VulnFixtures;
import com.luisppb16.vulnspotter.util.Json;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReportExportServiceTest {

  private static final ObjectMapper MAPPER = Json.MAPPER;

  @TempDir Path tempDir;

  /** One vulnerable Maven dependency (with a real fixed range) plus one clean dependency. */
  private static List<ScanResult> sampleResults() {
    OsvVulnerability vuln =
        new OsvVulnerability(
            "GHSA-test-1234",
            "Deserialization of untrusted data",
            "details",
            List.of("CVE-2024-0001"),
            null,
            null,
            null,
            List.of(
                new OsvVulnerability.Severity(
                    "CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")),
            List.of(
                new OsvVulnerability.Affected(
                    new OsvVulnerability.Package(
                        "com.fasterxml.jackson.core:jackson-databind", "Maven", null),
                    List.of(
                        new OsvVulnerability.Range(
                            "ECOSYSTEM",
                            List.of(
                                new OsvVulnerability.Event("0", null, null, null),
                                new OsvVulnerability.Event(null, "2.9.10", null, null)))),
                    null,
                    Map.of())),
            Collections.emptyList(),
            Collections.emptyMap());

    ScanResult vulnerable =
        new ScanResult(
            new OsvPackage("com.fasterxml.jackson.core:jackson-databind", "Maven", "2.9.0"),
            true,
            List.of(vuln));
    ScanResult clean =
        new ScanResult(new OsvPackage("org.safe:library", "Maven", "1.0.0"), false, List.of());
    return List.of(vulnerable, clean);
  }

  /** A vulnerable transitive package, the parent that pulls it in, and a resolver stub. */
  private static List<ScanResult> sampleTransitiveWithParent() {
    ScanResult vulnerable =
        VulnFixtures.result(
            VulnFixtures.pkgWithChains("g:a", "1.5.0", List.of(List.of("root:r", "g:a"))),
            true,
            VulnFixtures.vuln(
                "GHSA-test-1234",
                "DoS",
                null,
                null,
                List.of(
                    VulnFixtures.affectedWithWindows(
                        "g:a",
                        List.of(
                            VulnFixtures.range(
                                "ECOSYSTEM",
                                List.of(VulnFixtures.event("1.0.0", "2.0.0", null, null)))))),
                null,
                null));
    ScanResult parent = VulnFixtures.result(VulnFixtures.pkg("root:r", "1.2.3"), false);
    return List.of(vulnerable, parent);
  }

  private static TransitiveRemediationService parentRemediationStub() {
    TransitiveRemediationService resolver = mock(TransitiveRemediationService.class);
    when(resolver.resolve(any(OsvPackage.class), nullable(String.class), any()))
        .thenReturn(List.of(new ParentRemediation("root:r", "1.2.3", "4.1.0", "2.1.0")));
    return resolver;
  }

  @Test
  void exportsCsvWithProvenanceColumnAndPerBranchRangeForTransitives() throws Exception {
    // Given: a transitive dependency whose advisory declares two branches, like the real Jackson 3.
    OsvVulnerability vuln =
        VulnFixtures.vuln(
            "GHSA-test-1234",
            "jackson-core DoS",
            null,
            null,
            List.of(
                VulnFixtures.affectedWithWindows(
                    "tools.jackson.core:jackson-core",
                    List.of(
                        VulnFixtures.range(
                            "ECOSYSTEM",
                            List.of(
                                VulnFixtures.event("3.0.0", "3.1.7", null, null),
                                VulnFixtures.event("3.2.0", "3.2.3", null, null)))))),
            null,
            null);
    ScanResult transitive =
        VulnFixtures.result(
            VulnFixtures.pkgWithChains(
                "tools.jackson.core:jackson-core",
                "3.1.4",
                List.of(
                    List.of(
                        "com.jetbrains.intellij.platform:test-framework-core",
                        "tools.jackson.core:jackson-core"))),
            true,
            vuln);
    Path csvPath = tempDir.resolve("transitive.csv");

    // When
    ReportExportService.exportCsv(List.of(transitive), csvPath);

    // Then: the provenance column fills for known chains and each branch cell carries its fix.
    String content = Files.readString(csvPath);
    assertThat(content).contains("Summary,Provenance");
    assertThat(content)
        .contains("Branch 3.0.x: >=3.0.0, <3.1.7 (fix: 3.1.7) (install: 3.1.4)")
        .contains("Branch 3.2.x: >=3.2.0, <3.2.3 (fix: 3.2.3)")
        .contains("\"Transitive\"");
  }

  @Test
  void exportsJsonWithProvenanceAndAffectedBranches() throws Exception {
    // Given
    ScanResult transitive =
        VulnFixtures.result(
            VulnFixtures.pkgWithChains(
                "tools.jackson.core:jackson-core",
                "3.1.4",
                List.of(
                    List.of(
                        "com.jetbrains.intellij.platform:test-framework-core",
                        "tools.jackson.core:jackson-core"))),
            true,
            VulnFixtures.vuln(
                "GHSA-test-1234",
                "jackson-core DoS",
                null,
                null,
                List.of(
                    VulnFixtures.affectedWithWindows(
                        "tools.jackson.core:jackson-core",
                        List.of(
                            VulnFixtures.range(
                                "ECOSYSTEM",
                                List.of(
                                    VulnFixtures.event("3.0.0", "3.1.7", null, null),
                                    VulnFixtures.event("3.2.0", "3.2.3", null, null)))))),
                null,
                null));
    Path jsonPath = tempDir.resolve("transitive.json");

    // When
    ReportExportService.exportJsonReport("demo-project", List.of(transitive), jsonPath);

    // Then
    JsonNode root = MAPPER.readTree(jsonPath.toFile());
    JsonNode item = root.get("results").get(0);
    assertThat(item.get("provenance").asText()).isEqualTo("Transitive");
    assertThat(item.get("transitiveRoots").get(0).asText())
        .isEqualTo("com.jetbrains.intellij.platform:test-framework-core");
    JsonNode branch = item.get("vulnerabilities").get(0).get("affectedBranches").get(0);
    assertThat(branch.get("branch").asText()).isEqualTo("Branch 3.0.x");
    assertThat(branch.get("fixedVersion").asText()).isEqualTo("3.1.7");
    assertThat(branch.get("containsInstalledVersion").asBoolean()).isTrue();
    assertThat(item.get("vulnerabilities").get(0).get("affectedRanges").get(0).asText())
        .isEqualTo(">=3.0.0, <3.1.7");
  }

  @Test
  void exportsSarifWithBranchProperties() throws Exception {
    // Given
    ScanResult transitive =
        VulnFixtures.result(
            VulnFixtures.pkgWithChains("g:a", "1.5.0", List.of(List.of("root:r", "g:a"))),
            true,
            VulnFixtures.vuln(
                "GHSA-test-1234",
                "DoS",
                null,
                null,
                List.of(
                    VulnFixtures.affectedWithWindows(
                        "g:a",
                        List.of(
                            VulnFixtures.range(
                                "ECOSYSTEM",
                                List.of(VulnFixtures.event("1.0.0", "2.0.0", null, null)))))),
                null,
                null));
    Path sarifPath = tempDir.resolve("branches.sarif");

    // When
    ReportExportService.exportSarif(List.of(transitive), sarifPath);

    // Then
    JsonNode properties =
        MAPPER
            .readTree(sarifPath.toFile())
            .get("runs")
            .get(0)
            .get("results")
            .get(0)
            .get("properties");
    assertThat(properties.get("provenance").asText()).isEqualTo("Transitive");
    assertThat(properties.get("affectedBranches").get(0).get("fixedVersion").asText())
        .isEqualTo("2.0.0");
    assertThat(properties.get("affectedRange").asText())
        .isEqualTo("Branch 1.0.x: >=1.0.0, <2.0.0 (fix: 2.0.0)");
  }

  @Test
  void exportsMarkdownWithProvenanceAndBranchSubBullets() throws Exception {
    // Given
    ScanResult transitive =
        VulnFixtures.result(
            VulnFixtures.pkgWithChains("g:a", "1.5.0", List.of(List.of("root:r", "g:a"))),
            true,
            VulnFixtures.vuln(
                "GHSA-test-1234",
                "DoS",
                null,
                null,
                List.of(
                    VulnFixtures.affectedWithWindows(
                        "g:a",
                        List.of(
                            VulnFixtures.range(
                                "ECOSYSTEM",
                                List.of(VulnFixtures.event("1.0.0", "2.0.0", null, null)))))),
                null,
                null));
    Path mdPath = tempDir.resolve("branches.md");

    // When
    ReportExportService.exportMarkdown("demo-project", List.of(transitive), mdPath);

    // Then
    String md = Files.readString(mdPath);
    assertThat(md)
        .contains("Dependency provenance: Transitive dependency (via root:r)")
        .contains("- Branch 1.0.x: >=1.0.0, <2.0.0 (fix: 2.0.0) ← installed (1.5.0)");
  }

  @Test
  void exportsHtmlAndPdfFiles() throws Exception {
    String html = "<html><body><h1>Report</h1><p>content</p></body></html>";

    Path htmlPath = tempDir.resolve("report.html");
    Path pdfPath = tempDir.resolve("report.pdf");

    ReportExportService.exportHtml(html, htmlPath);
    ReportExportService.exportPdf(html, pdfPath);

    assertTrue(Files.exists(htmlPath));
    assertTrue(Files.size(htmlPath) > 0);
    assertTrue(Files.exists(pdfPath));
    assertTrue(Files.size(pdfPath) > 0);
  }

  @Test
  void exportsCsvWithOneRowPerVulnerabilityAndExpectedColumns() throws Exception {
    Path csvPath = tempDir.resolve("report.csv");

    ReportExportService.exportCsv(sampleResults(), csvPath);

    String content = Files.readString(csvPath);
    // UTF-8 BOM for Excel.
    assertThat(content).startsWith("\uFEFF");
    List<String> lines = content.substring(1).lines().toList();
    assertThat(lines.get(0))
        .isEqualTo(
            "Package,Version,Ecosystem,Vulnerability ID,CVE Aliases,Severity,CVSS,"
                + "Affected Range,Recommended Fix,Summary,Provenance,Dependency Paths,Parent Fix");
    // 1 header + 1 vulnerable row + 1 clean row.
    assertThat(lines).hasSize(3);
    assertThat(lines.get(1))
        .contains("\"com.fasterxml.jackson.core:jackson-databind\"")
        .contains("\"2.9.0\"")
        .contains("\"GHSA-test-1234\"")
        .contains("\"CVE-2024-0001\"")
        .contains("\"CRITICAL\"")
        .contains("9.8")
        .contains("\"2.9.10\"");
    assertThat(lines.get(2)).contains("\"org.safe:library\"").contains("(none)");
  }

  @Test
  void csvNeutralizesFormulaInjection() throws Exception {
    OsvVulnerability vuln =
        VulnFixtures.vuln(
            "=cmd|calc",
            "=HYPERLINK(\"http://evil\")",
            "details",
            null,
            List.of(),
            List.of(),
            Map.of());
    ScanResult result = VulnFixtures.result(VulnFixtures.pkg("g:a", "1.0"), true, vuln);
    Path csvPath = tempDir.resolve("inject.csv");

    ReportExportService.exportCsv(List.of(result), csvPath);

    String content = Files.readString(csvPath);
    // Fields starting with '=' must be prefixed with a quote so spreadsheets treat them as text.
    assertThat(content).contains("\"'=cmd|calc\"").contains("\"'=HYPERLINK(");
    assertThat(content).doesNotContain(",\"=cmd|calc\"");
  }

  @Test
  void exportsValidSarifWithLocationsAndRules() throws Exception {
    Path sarifPath = tempDir.resolve("report.sarif");

    ReportExportService.exportSarif(sampleResults(), sarifPath);

    JsonNode sarif = MAPPER.readTree(sarifPath.toFile());
    assertThat(sarif.get("version").asText()).isEqualTo("2.1.0");
    JsonNode run = sarif.get("runs").get(0);
    assertThat(run.get("tool").get("driver").get("name").asText()).isEqualTo("VulnSpotter");

    JsonNode rules = run.get("tool").get("driver").get("rules");
    assertThat(rules).hasSize(1);
    assertThat(rules.get(0).get("id").asText()).isEqualTo("GHSA-test-1234");
    assertThat(rules.get(0).get("helpUri").asText())
        .isEqualTo("https://osv.dev/vulnerability/GHSA-test-1234");

    // Only the vulnerable dependency produces a result; CRITICAL maps to "error".
    JsonNode results = run.get("results");
    assertThat(results).hasSize(1);
    JsonNode result = results.get(0);
    assertThat(result.get("ruleId").asText()).isEqualTo("GHSA-test-1234");
    assertThat(result.get("level").asText()).isEqualTo("error");
    assertThat(
            result
                .get("locations")
                .get(0)
                .get("physicalLocation")
                .get("artifactLocation")
                .get("uri")
                .asText())
        .isEqualTo("pom.xml");
    JsonNode properties = result.get("properties");
    assertThat(properties.get("package").asText())
        .isEqualTo("com.fasterxml.jackson.core:jackson-databind");
    assertThat(properties.get("recommendedFix").asText()).isEqualTo("2.9.10");
  }

  @Test
  void exportsJsonReportWithSummaryAndVulnerabilityDetails() throws Exception {
    Path jsonPath = tempDir.resolve("report.json");

    ReportExportService.exportJsonReport("demo-project", sampleResults(), jsonPath);

    JsonNode root = MAPPER.readTree(jsonPath.toFile());
    assertThat(root.get("project").asText()).isEqualTo("demo-project");
    assertThat(root.get("summary").get("totalDependencies").asInt()).isEqualTo(2);
    assertThat(root.get("summary").get("vulnerableDependencies").asInt()).isEqualTo(1);
    assertThat(root.get("summary").get("totalVulnerabilities").asInt()).isEqualTo(1);

    JsonNode vulnerable = root.get("results").get(0);
    assertThat(vulnerable.get("recommendedFix").asText()).isEqualTo("2.9.10");
    JsonNode vuln = vulnerable.get("vulnerabilities").get(0);
    assertThat(vuln.get("id").asText()).isEqualTo("GHSA-test-1234");
    assertThat(vuln.get("severity").asText()).isEqualTo("CRITICAL");
    assertThat(vuln.get("cvssScore").asDouble()).isEqualTo(9.8);
    assertThat(vuln.get("fixedVersion").asText()).isEqualTo("2.9.10");
  }

  @Test
  void exportsMarkdownReport() throws Exception {
    Path mdPath = tempDir.resolve("report.md");

    ReportExportService.exportMarkdown("demo-project", sampleResults(), mdPath);

    String md = Files.readString(mdPath);
    assertThat(md)
        .contains("# VulnSpotter Vulnerability Report")
        .contains("`com.fasterxml.jackson.core:jackson-databind` @ 2.9.0")
        .contains("Recommended fix: **2.9.10**")
        .contains("[GHSA-test-1234](https://osv.dev/vulnerability/GHSA-test-1234)")
        .contains("CRITICAL");
  }

  @Test
  void exportsConfiguredSourcesInJsonSarifAndMarkdown() throws Exception {
    // Given: one custom source configured by the user.
    List<VulnerabilitySource> sources =
        List.of(new VulnerabilitySource("custom", "Custom", "https://example.com/vuln/{id}"));
    Path jsonPath = tempDir.resolve("sources.json");
    Path sarifPath = tempDir.resolve("sources.sarif");
    Path mdPath = tempDir.resolve("sources.md");

    // When
    ReportExportService.exportJsonReport("demo-project", sampleResults(), null, sources, jsonPath);
    ReportExportService.exportSarif(sampleResults(), null, sources, sarifPath);
    ReportExportService.exportMarkdown("demo-project", sampleResults(), null, sources, mdPath);

    // Then
    JsonNode vuln =
        MAPPER.readTree(jsonPath.toFile()).get("results").get(0).get("vulnerabilities").get(0);
    assertThat(vuln.get("sources").get(0).get("name").asText()).isEqualTo("Custom");
    assertThat(vuln.get("sources").get(0).get("url").asText())
        .isEqualTo("https://example.com/vuln/GHSA-test-1234");

    JsonNode properties =
        MAPPER
            .readTree(sarifPath.toFile())
            .get("runs")
            .get(0)
            .get("results")
            .get(0)
            .get("properties");
    assertThat(properties.get("sources").get(0).get("url").asText())
        .isEqualTo("https://example.com/vuln/GHSA-test-1234");

    assertThat(Files.readString(mdPath))
        .contains("[Custom](<https://example.com/vuln/GHSA-test-1234>)");
  }

  @Test
  void exportsCsvParentFixColumnForTransitiveFindings() throws Exception {
    // Given: a transitive finding whose resolver deduces the fixing parent release.
    TransitiveRemediationService resolver = parentRemediationStub();
    Path csvPath = tempDir.resolve("parent-fix.csv");

    // When
    ReportExportService.exportCsv(sampleTransitiveWithParent(), resolver, csvPath);

    // Then: the cell carries the root, its current version, the target and the shipped child.
    assertThat(Files.readString(csvPath))
        .contains("Summary,Provenance,Dependency Paths,Parent Fix")
        .contains("\"root:r > g:a\"")
        .contains("\"root:r 1.2.3 → 4.1.0 (ships 2.1.0)\"");
  }

  @Test
  void exportsCsvWithoutParentFixWhenTheResolverIsAbsent() throws Exception {
    // Given
    Path csvPath = tempDir.resolve("parent-fix-absent.csv");

    // When
    ReportExportService.exportCsv(sampleTransitiveWithParent(), csvPath);

    // Then: the legacy two-argument export still names the root with its resolved version only.
    assertThat(Files.readString(csvPath)).contains("\"root:r 1.2.3\"");
  }

  @Test
  void exportsJsonWithParentVersionsAndParentRemediations() throws Exception {
    // Given
    TransitiveRemediationService resolver = parentRemediationStub();
    Path jsonPath = tempDir.resolve("parents.json");

    // When
    ReportExportService.exportJsonReport(
        "demo-project", sampleTransitiveWithParent(), resolver, jsonPath);

    // Then
    JsonNode item = MAPPER.readTree(jsonPath.toFile()).get("results").get(0);
    assertThat(item.get("parentVersions").get("root:r").asText()).isEqualTo("1.2.3");
    JsonNode remediation = item.get("parentRemediations").get(0);
    assertThat(remediation.get("root").asText()).isEqualTo("root:r");
    assertThat(remediation.get("currentVersion").asText()).isEqualTo("1.2.3");
    assertThat(remediation.get("targetVersion").asText()).isEqualTo("4.1.0");
    assertThat(remediation.get("shipsChildVersion").asText()).isEqualTo("2.1.0");
  }

  @Test
  void exportsSarifWithParentRemediationProperties() throws Exception {
    // Given
    TransitiveRemediationService resolver = parentRemediationStub();
    Path sarifPath = tempDir.resolve("parents.sarif");

    // When
    ReportExportService.exportSarif(sampleTransitiveWithParent(), resolver, sarifPath);

    // Then
    JsonNode properties =
        MAPPER
            .readTree(sarifPath.toFile())
            .get("runs")
            .get(0)
            .get("results")
            .get(0)
            .get("properties");
    assertThat(properties.get("parentRemediations").get(0).get("targetVersion").asText())
        .isEqualTo("4.1.0");
    assertThat(properties.get("parentRemediations").get(0).get("shipsChildVersion").asText())
        .isEqualTo("2.1.0");
  }

  @Test
  void exportsMarkdownWithTransitiveFixLine() throws Exception {
    // Given
    TransitiveRemediationService resolver = parentRemediationStub();
    Path mdPath = tempDir.resolve("parents.md");

    // When
    ReportExportService.exportMarkdown(
        "demo-project", sampleTransitiveWithParent(), resolver, mdPath);

    // Then
    assertThat(Files.readString(mdPath))
        .contains("Dependency provenance: Transitive dependency (via root:r 1.2.3)")
        .contains("Transitive fix: upgrade `root:r` from 1.2.3 to **4.1.0** (ships `g:a` 2.1.0)");
  }

  @Test
  void exportsCsvWithDependencyPathsColumnForChains() throws Exception {
    // Given: a transitive dependency reached through two different chains.
    ScanResult multi =
        VulnFixtures.result(
            VulnFixtures.pkgWithChains(
                "g:a",
                "1.5.0",
                List.of(List.of("root:b", "mid:m", "g:a"), List.of("root:a", "g:a"))),
            true,
            VulnFixtures.cvss("GHSA-test-1234", "9.8"));
    Path csvPath = tempDir.resolve("paths.csv");

    // When
    ReportExportService.exportCsv(List.of(multi), csvPath);

    // Then: the column carries every sorted "a > b" path, one chain per " | " segment.
    assertThat(Files.readString(csvPath)).contains("\"root:a > g:a | root:b > mid:m > g:a\"");
  }

  @Test
  void exportsCsvKeepingTheColumnCountWhenThereAreNoChains() throws Exception {
    // Given: the clean row of the sample set carries no chains.
    Path csvPath = tempDir.resolve("empty-paths.csv");

    // When
    ReportExportService.exportCsv(sampleResults(), csvPath);

    // Then: the empty paths cell keeps the clean row aligned with the 13-column header.
    String cleanRow = Files.readString(csvPath).substring(1).lines().toList().get(2);
    assertThat(cleanRow)
        .isEqualTo("\"org.safe:library\",\"1.0.0\",\"Maven\",(none),,,,,,\"\",\"\",\"\",\"\",");
  }

  @Test
  void exportsJsonAndSarifWithRawDependencyChains() throws Exception {
    // Given
    ScanResult transitive =
        VulnFixtures.result(
            VulnFixtures.pkgWithChains("g:a", "1.5.0", List.of(List.of("root:r", "g:a"))),
            true,
            VulnFixtures.cvss("GHSA-test-1234", "9.8"));

    // When
    Path jsonPath = tempDir.resolve("chains.json");
    Path sarifPath = tempDir.resolve("chains.sarif");
    ReportExportService.exportJsonReport("demo-project", List.of(transitive), jsonPath);
    ReportExportService.exportSarif(List.of(transitive), sarifPath);

    // Then: both formats carry the raw chains the scan resolved.
    JsonNode chains =
        MAPPER.readTree(jsonPath.toFile()).get("results").get(0).get("dependencyChains");
    assertThat(chains.get(0).get(0).asText()).isEqualTo("root:r");
    assertThat(chains.get(0).get(1).asText()).isEqualTo("g:a");
    JsonNode sarifChains =
        MAPPER
            .readTree(sarifPath.toFile())
            .get("runs")
            .get(0)
            .get("results")
            .get(0)
            .get("properties")
            .get("dependencyChains");
    assertThat(sarifChains.get(0).get(0).asText()).isEqualTo("root:r");
  }

  @Test
  void exportsMarkdownWithDependencyTreeBlock() throws Exception {
    // Given
    ScanResult transitive =
        VulnFixtures.result(
            VulnFixtures.pkgWithChains("g:a", "1.5.0", List.of(List.of("root:r", "g:a"))),
            true,
            VulnFixtures.cvss("GHSA-test-1234", "9.8"));
    Path mdPath = tempDir.resolve("tree.md");

    // When
    ReportExportService.exportMarkdown("demo-project", List.of(transitive), null, mdPath);

    // Then
    assertThat(Files.readString(mdPath))
        .contains("Dependency tree:\n```\ndemo-project\n└─ root:r\n   └─ ⚠️ g:a 1.5.0\n```");
  }
}
