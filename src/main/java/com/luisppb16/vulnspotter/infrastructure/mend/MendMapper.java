/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.infrastructure.mend;

import com.luisppb16.vulnspotter.domain.model.Ecosystem;
import com.luisppb16.vulnspotter.domain.model.OsvPackage;
import com.luisppb16.vulnspotter.domain.model.OsvVulnerability;
import com.luisppb16.vulnspotter.domain.model.PackageKey;
import com.luisppb16.vulnspotter.domain.service.VersionUtil;
import com.luisppb16.vulnspotter.infrastructure.osv.ProjectConstants;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

final class MendMapper {

  private static final int MAX_SUMMARY_LENGTH = 240;
  private static final Pattern PEP503_SEPARATORS = Pattern.compile("[-_.]+");

  private MendMapper() {}

  static Map<PackageKey, List<OsvVulnerability>> toVulnerabilityMap(
      List<MendModels.Alert> alerts, List<OsvPackage> packages) {
    if (alerts == null || alerts.isEmpty() || packages == null || packages.isEmpty()) {
      return Map.of();
    }
    Index index = Index.of(packages);
    Map<PackageKey, List<OsvVulnerability>> byPackage = new LinkedHashMap<>();
    Map<PackageKey, Set<String>> idsByPackage = new HashMap<>();

    for (MendModels.Alert alert : alerts) {
      if (!isActive(alert) || alert.component() == null || alert.vulnerability() == null) {
        continue;
      }
      String vulnerabilityName = trimToNull(alert.vulnerability().name());
      if (vulnerabilityName == null) {
        continue;
      }
      for (OsvPackage pkg : index.match(alert.component())) {
        PackageKey key = new PackageKey(pkg.name(), pkg.version(), pkg.ecosystem());
        Set<String> ids = idsByPackage.computeIfAbsent(key, ignored -> new HashSet<>());
        if (!ids.add(vulnerabilityName.toUpperCase(Locale.ROOT))) {
          continue;
        }
        byPackage
            .computeIfAbsent(key, ignored -> new ArrayList<>())
            .add(toOsvVulnerability(alert, pkg));
      }
    }

    Map<PackageKey, List<OsvVulnerability>> snapshot = new LinkedHashMap<>();
    byPackage.forEach((key, value) -> snapshot.put(key, List.copyOf(value)));
    return Map.copyOf(snapshot);
  }

  static OsvVulnerability toOsvVulnerability(MendModels.Alert alert, OsvPackage pkg) {
    MendModels.Vulnerability vuln = alert.vulnerability();
    String id = vuln.name();
    String description = vuln.description();
    String fix = fixVersion(alert);

    List<OsvVulnerability.Affected> affected = List.of();
    if (fix != null && VersionUtil.compareVersions(fix, pkg.version()) > 0) {
      affected =
          List.of(
              new OsvVulnerability.Affected(
                  new OsvVulnerability.Package(pkg.name(), pkg.ecosystem(), null),
                  List.of(
                      new OsvVulnerability.Range(
                          "ECOSYSTEM",
                          List.of(new OsvVulnerability.Event(pkg.version(), fix, null, null)))),
                  List.of(),
                  Map.of("source", MendConstants.SOURCE_MEND)));
    }

    return new OsvVulnerability(
        id,
        summary(description, id),
        description,
        List.of(),
        null,
        vuln.publishDate(),
        vuln.modifiedDate(),
        severities(vuln),
        affected,
        references(alert),
        databaseSpecific(alert, fix));
  }

  static String fixVersion(MendModels.Alert alert) {
    MendModels.TopFix topFix = alert.topFix();
    if (topFix == null) {
      return null;
    }
    String type = topFix.type();
    if (type != null && !"UPGRADE_VERSION".equalsIgnoreCase(type)) {
      return null;
    }
    String vulnerabilityName =
        alert.vulnerability() == null ? null : trimToNull(alert.vulnerability().name());
    String fixName = trimToNull(topFix.vulnerability());
    if (vulnerabilityName != null
        && fixName != null
        && !vulnerabilityName.equalsIgnoreCase(fixName)) {
      return null;
    }
    String fix = trimToNull(topFix.fixResolution());
    return fix != null ? fix : trimToNull(topFix.minimalFixVersionFromExtraData());
  }

  private static boolean isActive(MendModels.Alert alert) {
    if (alert == null) {
      return false;
    }
    MendModels.AlertInfo info = alert.alertInfo();
    if (info != null && info.status() != null && !"ACTIVE".equalsIgnoreCase(info.status())) {
      return false;
    }
    MendModels.Component component = alert.component();
    return component == null
        || component.componentType() == null
        || !"SOURCE FILE".equalsIgnoreCase(component.componentType());
  }

  private static List<OsvVulnerability.Severity> severities(MendModels.Vulnerability vuln) {
    List<OsvVulnerability.Severity> severities = new ArrayList<>();
    if (vuln.vulnerabilityScoring() != null) {
      for (MendModels.Scoring scoring : vuln.vulnerabilityScoring()) {
        if (scoring == null) {
          continue;
        }
        String score = trimToNull(scoring.scoreMetadataVector());
        if (score == null && scoring.score() != null) {
          score = String.valueOf(scoring.score());
        }
        if (score == null) {
          continue;
        }
        severities.add(new OsvVulnerability.Severity(cvssType(scoring.type()), score));
      }
    }
    if (severities.isEmpty() && vuln.score() != null) {
      severities.add(new OsvVulnerability.Severity("CVSS_V3", String.valueOf(vuln.score())));
    }
    return List.copyOf(severities);
  }

  private static String cvssType(String type) {
    return switch (type == null ? "" : type) {
      case "CVSS_2" -> "CVSS_V2";
      case "CVSS_4" -> "CVSS_V4";
      default -> "CVSS_V3";
    };
  }

  private static List<OsvVulnerability.Reference> references(MendModels.Alert alert) {
    LinkedHashSet<String> urls = new LinkedHashSet<>();
    if (alert.vulnerability().references() != null) {
      for (MendModels.Reference reference : alert.vulnerability().references()) {
        if (reference == null) {
          continue;
        }
        String url = trimToNull(reference.url());
        if (url == null) {
          url = trimToNull(reference.value());
        }
        if (url != null) {
          urls.add(url);
        }
      }
    }

    List<OsvVulnerability.Reference> references = new ArrayList<>();
    urls.forEach(url -> references.add(new OsvVulnerability.Reference("WEB", url)));

    MendModels.TopFix topFix = alert.topFix();
    String fixUrl = topFix == null ? null : trimToNull(topFix.url());
    if (fixUrl != null && urls.add(fixUrl)) {
      references.add(new OsvVulnerability.Reference("FIX", fixUrl));
    }
    return List.copyOf(references);
  }

  private static Map<String, Object> databaseSpecific(MendModels.Alert alert, String fix) {
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("source", MendConstants.SOURCE_MEND);
    String severity = trimToNull(alert.vulnerability().severity());
    if (severity != null) {
      data.put("severity", severity);
    }
    String id = trimToNull(alert.vulnerability().name());
    if (id != null) {
      data.put("mendUrl", ProjectConstants.MEND_WEB_VULN_URL + id);
    }
    if (fix != null) {
      data.put("mendFixVersion", fix);
    }
    return Map.copyOf(data);
  }

  private static String summary(String description, String id) {
    String text = trimToNull(description);
    if (text == null) {
      return id;
    }
    int newline = text.indexOf('\n');
    String line = newline >= 0 ? text.substring(0, newline).trim() : text;
    return line.length() <= MAX_SUMMARY_LENGTH
        ? line
        : line.substring(0, MAX_SUMMARY_LENGTH).trim() + "…";
  }

  private static String mavenKey(String name, String version) {
    return name + "@" + version.trim();
  }

  private static String npmKey(String name, String version) {
    return name.toLowerCase(Locale.ROOT) + "@" + version.trim();
  }

  private static String pypiKey(String name, String version) {
    return PEP503_SEPARATORS.matcher(name.toLowerCase(Locale.ROOT)).replaceAll("-")
        + "@"
        + version.trim();
  }

  private static String goKey(String name, String version) {
    return name + "@" + stripLeadingV(version);
  }

  private static String stripLeadingV(String version) {
    String trimmed = version.trim();
    return trimmed.startsWith("v") ? trimmed.substring(1) : trimmed;
  }

  private static String trimToNull(String value) {
    if (value == null) {
      return null;
    }
    String trimmed = value.trim();
    return trimmed.isEmpty() ? null : trimmed;
  }

  private static void add(Map<String, List<OsvPackage>> map, String key, OsvPackage pkg) {
    map.computeIfAbsent(key, ignored -> new ArrayList<>()).add(pkg);
  }

  private record Index(
      Map<String, List<OsvPackage>> maven,
      Map<String, List<OsvPackage>> npm,
      Map<String, List<OsvPackage>> pypi,
      Map<String, List<OsvPackage>> go) {

    static Index of(List<OsvPackage> packages) {
      Map<String, List<OsvPackage>> maven = new HashMap<>();
      Map<String, List<OsvPackage>> npm = new HashMap<>();
      Map<String, List<OsvPackage>> pypi = new HashMap<>();
      Map<String, List<OsvPackage>> go = new HashMap<>();

      for (OsvPackage pkg : packages) {
        if (pkg == null || pkg.name() == null || pkg.version() == null) {
          continue;
        }
        String ecosystem = pkg.ecosystem() == null ? "" : pkg.ecosystem();
        switch (ecosystem) {
          case Ecosystem.MAVEN -> add(maven, mavenKey(pkg.name(), pkg.version()), pkg);
          case Ecosystem.NPM -> add(npm, npmKey(pkg.name(), pkg.version()), pkg);
          case Ecosystem.PYPI -> add(pypi, pypiKey(pkg.name(), pkg.version()), pkg);
          case Ecosystem.GO -> add(go, goKey(pkg.name(), pkg.version()), pkg);
          default -> {
            add(npm, npmKey(pkg.name(), pkg.version()), pkg);
            add(pypi, pypiKey(pkg.name(), pkg.version()), pkg);
            add(go, goKey(pkg.name(), pkg.version()), pkg);
          }
        }
      }
      return new Index(maven, npm, pypi, go);
    }

    List<OsvPackage> match(MendModels.Component component) {
      String version = trimToNull(component.version());
      if (version == null) {
        return List.of();
      }
      String groupId = trimToNull(component.groupId());
      String artifactId = trimToNull(component.artifactId());
      if (groupId != null && artifactId != null) {
        return maven.getOrDefault(mavenKey(groupId + ":" + artifactId, version), List.of());
      }

      String name = trimToNull(component.name());
      if (name == null) {
        return List.of();
      }

      String hint =
          component.libraryType() == null ? "" : component.libraryType().toLowerCase(Locale.ROOT);
      Set<OsvPackage> matches = new LinkedHashSet<>();
      if (hint.contains("npm") || hint.contains("node") || hint.contains("javascript")) {
        matches.addAll(npm.getOrDefault(npmKey(name, version), List.of()));
      } else if (hint.contains("python") || hint.contains("pypi")) {
        matches.addAll(pypi.getOrDefault(pypiKey(name, version), List.of()));
      } else if (hint.contains("golang")
          || hint.contains("go_module")
          || hint.contains("go-module")
          || hint.equals("go")) {
        matches.addAll(go.getOrDefault(goKey(name, version), List.of()));
      } else if (hint.contains("maven") || hint.contains("java")) {
        return List.of();
      } else {
        matches.addAll(npm.getOrDefault(npmKey(name, version), List.of()));
        matches.addAll(pypi.getOrDefault(pypiKey(name, version), List.of()));
        matches.addAll(go.getOrDefault(goKey(name, version), List.of()));
      }
      return List.copyOf(matches);
    }
  }
}
