/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.infrastructure.mend;

import static org.assertj.core.api.Assertions.assertThat;

import com.luisppb16.vulnspotter.domain.model.Ecosystem;
import com.luisppb16.vulnspotter.domain.model.OsvPackage;
import com.luisppb16.vulnspotter.domain.model.OsvVulnerability;
import com.luisppb16.vulnspotter.domain.model.PackageKey;
import com.luisppb16.vulnspotter.domain.service.FixedVersionResolver;
import com.luisppb16.vulnspotter.domain.service.SeverityAnalyzer;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("MendMapper Test Suite")
class MendMapperTest {

  private static final String HIGH_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H";

  private static MendModels.Component maven(String groupId, String artifactId, String version) {
    return new MendModels.Component(
        "component-uuid",
        artifactId,
        groupId,
        artifactId,
        version,
        "Library",
        "MAVEN_ARTIFACT",
        true);
  }

  private static MendModels.Component named(String name, String version, String libraryType) {
    return new MendModels.Component(
        "component-uuid", name, null, null, version, "Library", libraryType, true);
  }

  private static MendModels.Vulnerability vulnerability(String name) {
    return new MendModels.Vulnerability(
        name,
        "CVE",
        "First line\nSecond line",
        7.5,
        "HIGH",
        "2024-01-01T00:00:00Z",
        "2024-01-02T00:00:00Z",
        List.of(new MendModels.Scoring(7.5, "HIGH", "CVSS_3", HIGH_VECTOR)),
        List.of(new MendModels.Reference("x", "source", "https://example.com/advisory")));
  }

  private static MendModels.TopFix upgradeFix(String vulnerability, String version) {
    return new MendModels.TopFix(
        "UPGRADE_VERSION", "https://example.com/fix", version, null, vulnerability);
  }

  private static MendModels.Alert alert(
      String status,
      MendModels.Component component,
      MendModels.Vulnerability vulnerability,
      MendModels.TopFix topFix) {
    return new MendModels.Alert(
        "alert-uuid",
        vulnerability.name(),
        "SECURITY_VULNERABILITY",
        new MendModels.AlertInfo(status),
        component,
        vulnerability,
        topFix);
  }

  @Test
  @DisplayName("should_match_maven_library_by_group_artifact_and_version")
  void shouldMatchMavenLibrary() {
    // Given
    OsvPackage pkg = new OsvPackage("org.example:lib", Ecosystem.MAVEN, "1.0.0");
    MendModels.Alert alert =
        alert(
            "ACTIVE",
            maven("org.example", "lib", "1.0.0"),
            vulnerability("CVE-2024-0001"),
            upgradeFix("CVE-2024-0001", "1.0.1"));

    // When
    Map<PackageKey, List<OsvVulnerability>> result =
        MendMapper.toVulnerabilityMap(List.of(alert), List.of(pkg));

    // Then
    PackageKey key = new PackageKey("org.example:lib", "1.0.0", Ecosystem.MAVEN);
    assertThat(result).containsOnlyKeys(key);
    OsvVulnerability vuln = result.get(key).getFirst();
    assertThat(vuln.id()).isEqualTo("CVE-2024-0001");
    assertThat(vuln.summary()).isEqualTo("First line");
    assertThat(vuln.details()).contains("Second line");
    assertThat(SeverityAnalyzer.getSeverity(vuln)).isEqualTo(SeverityAnalyzer.HIGH);
    assertThat(SeverityAnalyzer.getBaseScore(vuln)).isEqualTo(7.5);
    assertThat(FixedVersionResolver.resolve(vuln, pkg.name(), pkg.version())).isEqualTo("1.0.1");
    assertThat(vuln.references())
        .extracting(OsvVulnerability.Reference::url)
        .contains("https://example.com/advisory", "https://example.com/fix");
    assertThat(vuln.databaseSpecific()).containsEntry("source", "MEND");
    assertThat(vuln.databaseSpecific())
        .containsEntry("mendUrl", "https://www.mend.io/vulnerability-database/CVE-2024-0001");
  }

  @Test
  @DisplayName("should_not_match_maven_library_with_other_group_or_version")
  void shouldNotMatchOtherGroupOrVersion() {
    // Given
    OsvPackage pkg = new OsvPackage("org.example:lib", Ecosystem.MAVEN, "1.0.0");
    MendModels.Alert otherGroup =
        alert(
            "ACTIVE",
            maven("org.evil", "lib", "1.0.0"),
            vulnerability("CVE-2024-0001"),
            upgradeFix("CVE-2024-0001", "1.0.1"));
    MendModels.Alert otherVersion =
        alert(
            "ACTIVE",
            maven("org.example", "lib", "2.0.0"),
            vulnerability("CVE-2024-0002"),
            upgradeFix("CVE-2024-0002", "2.0.1"));

    // When
    Map<PackageKey, List<OsvVulnerability>> result =
        MendMapper.toVulnerabilityMap(List.of(otherGroup, otherVersion), List.of(pkg));

    // Then
    assertThat(result).isEmpty();
  }

  @Test
  @DisplayName("should_match_npm_library_case_insensitively")
  void shouldMatchNpmCaseInsensitively() {
    // Given
    OsvPackage pkg = new OsvPackage("Lodash", Ecosystem.NPM, "4.17.20");
    MendModels.Alert alert =
        alert(
            "ACTIVE",
            named("lodash", "4.17.20", "NPM"),
            vulnerability("CVE-2024-0003"),
            upgradeFix("CVE-2024-0003", "4.17.21"));

    // When
    Map<PackageKey, List<OsvVulnerability>> result =
        MendMapper.toVulnerabilityMap(List.of(alert), List.of(pkg));

    // Then
    assertThat(result).containsOnlyKeys(new PackageKey("Lodash", "4.17.20", Ecosystem.NPM));
  }

  @Test
  @DisplayName("should_match_pypi_library_with_pep503_normalization")
  void shouldMatchPypiWithPep503Normalization() {
    // Given
    OsvPackage pkg = new OsvPackage("zope.interface", Ecosystem.PYPI, "5.0.0");
    MendModels.Alert alert =
        alert(
            "ACTIVE",
            named("zope-interface", "5.0.0", "PYTHON"),
            vulnerability("CVE-2024-0004"),
            upgradeFix("CVE-2024-0004", "5.0.1"));

    // When
    Map<PackageKey, List<OsvVulnerability>> result =
        MendMapper.toVulnerabilityMap(List.of(alert), List.of(pkg));

    // Then
    assertThat(result).containsOnlyKeys(new PackageKey("zope.interface", "5.0.0", Ecosystem.PYPI));
  }

  @Test
  @DisplayName("should_match_go_module_ignoring_v_prefix")
  void shouldMatchGoModuleIgnoringVPrefix() {
    // Given
    OsvPackage pkg = new OsvPackage("github.com/example/lib", Ecosystem.GO, "1.2.3");
    MendModels.Alert alert =
        alert(
            "ACTIVE",
            named("github.com/example/lib", "v1.2.3", "GOLANG"),
            vulnerability("CVE-2024-0005"),
            upgradeFix("CVE-2024-0005", "1.2.4"));

    // When
    Map<PackageKey, List<OsvVulnerability>> result =
        MendMapper.toVulnerabilityMap(List.of(alert), List.of(pkg));

    // Then
    assertThat(result)
        .containsOnlyKeys(new PackageKey("github.com/example/lib", "1.2.3", Ecosystem.GO));
  }

  @Test
  @DisplayName("should_ignore_non_active_alerts_and_source_file_components")
  void shouldIgnoreInactiveAlertsAndSourceFiles() {
    // Given
    OsvPackage pkg = new OsvPackage("org.example:lib", Ecosystem.MAVEN, "1.0.0");
    MendModels.Alert ignoredByStatus =
        alert(
            "IGNORED",
            maven("org.example", "lib", "1.0.0"),
            vulnerability("CVE-2024-0001"),
            upgradeFix("CVE-2024-0001", "1.0.1"));
    MendModels.Component sourceFile =
        new MendModels.Component(
            "component-uuid",
            "lib",
            "org.example",
            "lib",
            "1.0.0",
            "Source File",
            "MAVEN_ARTIFACT",
            true);
    MendModels.Alert ignoredByType =
        alert(
            "ACTIVE",
            sourceFile,
            vulnerability("CVE-2024-0002"),
            upgradeFix("CVE-2024-0002", "1.0.1"));

    // When
    Map<PackageKey, List<OsvVulnerability>> result =
        MendMapper.toVulnerabilityMap(List.of(ignoredByStatus, ignoredByType), List.of(pkg));

    // Then
    assertThat(result).isEmpty();
  }

  @Test
  @DisplayName("should_keep_one_record_per_vulnerability_when_alerts_repeat")
  void shouldDeduplicateRepeatedAlerts() {
    // Given
    OsvPackage pkg = new OsvPackage("org.example:lib", Ecosystem.MAVEN, "1.0.0");
    MendModels.Alert first =
        alert(
            "ACTIVE",
            maven("org.example", "lib", "1.0.0"),
            vulnerability("CVE-2024-0001"),
            upgradeFix("CVE-2024-0001", "1.0.1"));
    MendModels.Alert second =
        alert("ACTIVE", maven("org.example", "lib", "1.0.0"), vulnerability("cve-2024-0001"), null);

    // When
    Map<PackageKey, List<OsvVulnerability>> result =
        MendMapper.toVulnerabilityMap(List.of(first, second), List.of(pkg));

    // Then
    assertThat(result.values().iterator().next()).hasSize(1);
  }

  @Test
  @DisplayName("should_not_offer_downgrade_when_fix_is_not_greater_than_installed")
  void shouldNotOfferDowngrade() {
    // Given
    OsvPackage pkg = new OsvPackage("org.example:lib", Ecosystem.MAVEN, "2.0.0");
    MendModels.Alert alert =
        alert(
            "ACTIVE",
            maven("org.example", "lib", "2.0.0"),
            vulnerability("CVE-2024-0001"),
            upgradeFix("CVE-2024-0001", "1.0.1"));

    // When
    Map<PackageKey, List<OsvVulnerability>> result =
        MendMapper.toVulnerabilityMap(List.of(alert), List.of(pkg));

    // Then
    OsvVulnerability vuln = result.values().iterator().next().getFirst();
    assertThat(vuln.affected()).isEmpty();
    assertThat(FixedVersionResolver.resolve(vuln, pkg.name(), pkg.version()))
        .isEqualTo(FixedVersionResolver.UNKNOWN);
  }

  @Test
  @DisplayName("should_use_minimal_fix_version_and_ignore_non_upgrade_fixes")
  void shouldUseMinimalFixVersionAndIgnoreNonUpgradeFixes() {
    // Given
    OsvPackage pkg = new OsvPackage("org.example:lib", Ecosystem.MAVEN, "1.0.0");
    MendModels.TopFix minimal =
        new MendModels.TopFix("UPGRADE_VERSION", null, null, "1.0.2", "CVE-2024-0001");
    MendModels.TopFix patch =
        new MendModels.TopFix("PATCH", "https://example.com/patch", "1.0.3", null, "CVE-2024-0002");
    MendModels.TopFix otherVulnerability =
        new MendModels.TopFix("UPGRADE_VERSION", null, "1.0.4", null, "CVE-2024-9999");

    // When
    OsvVulnerability minimalVuln =
        MendMapper.toOsvVulnerability(
            alert(
                "ACTIVE",
                maven("org.example", "lib", "1.0.0"),
                vulnerability("CVE-2024-0001"),
                minimal),
            pkg);
    OsvVulnerability patchVuln =
        MendMapper.toOsvVulnerability(
            alert(
                "ACTIVE",
                maven("org.example", "lib", "1.0.0"),
                vulnerability("CVE-2024-0002"),
                patch),
            pkg);
    OsvVulnerability otherVuln =
        MendMapper.toOsvVulnerability(
            alert(
                "ACTIVE",
                maven("org.example", "lib", "1.0.0"),
                vulnerability("CVE-2024-0003"),
                otherVulnerability),
            pkg);

    // Then
    assertThat(FixedVersionResolver.resolve(minimalVuln, pkg.name(), pkg.version()))
        .isEqualTo("1.0.2");
    assertThat(patchVuln.affected()).isEmpty();
    assertThat(otherVuln.affected()).isEmpty();
  }

  @Test
  @DisplayName("should_fall_back_to_mend_severity_and_summary")
  void shouldFallBackToMendSeverityAndSummary() {
    // Given
    MendModels.Vulnerability withoutScoring =
        new MendModels.Vulnerability(
            "WS-2024-0001", "WS", null, null, "MEDIUM", null, null, List.of(), List.of());

    // When
    OsvVulnerability vuln =
        MendMapper.toOsvVulnerability(
            alert(
                "ACTIVE",
                maven("org.example", "lib", "1.0.0"),
                withoutScoring,
                upgradeFix("WS-2024-0001", "1.0.1")),
            new OsvPackage("org.example:lib", Ecosystem.MAVEN, "1.0.0"));

    // Then
    assertThat(vuln.summary()).isEqualTo("WS-2024-0001");
    assertThat(SeverityAnalyzer.getSeverity(vuln)).isEqualTo(SeverityAnalyzer.MEDIUM);
  }
}
