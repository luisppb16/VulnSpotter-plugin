/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.settings;

import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.components.PersistentStateComponent;
import com.intellij.openapi.components.Service;
import com.intellij.openapi.components.State;
import com.intellij.openapi.components.Storage;
import com.intellij.util.xmlb.XmlSerializerUtil;
import com.luisppb16.vulnspotter.domain.model.VulnerabilitySource;
import java.util.ArrayList;
import java.util.List;
import org.jetbrains.annotations.NotNull;

@State(name = "VulnSpotterSettings", storages = @Storage("vulnSpotterSettings.xml"))
@Service(Service.Level.APP)
public final class VulnSpotterSettings implements PersistentStateComponent<VulnSpotterSettings> {

  public static final String DEFAULT_MEND_BASE_URL = "https://api-saas.mend.io";

  private int cacheDurationMinutes = 60;
  private boolean disableVulnerabilityCache = false;
  private String minimumSeverity = "LOW";
  private List<String> ignoredCves = new ArrayList<>();
  private List<VulnerabilitySource> vulnerabilitySources;
  private boolean autoScanOnSync = true;
  private boolean analyzeOnProjectOpen = false;
  private boolean mendEnabled = false;
  private String mendBaseUrl = DEFAULT_MEND_BASE_URL;
  private String mendEmail = "";
  private String mendOrgToken = "";
  private String mendProjectToken = "";

  public static VulnSpotterSettings getInstance() {
    return ApplicationManager.getApplication().getService(VulnSpotterSettings.class);
  }

  public static String normalizeMendBaseUrl(String value) {
    if (value == null || value.isBlank()) {
      return DEFAULT_MEND_BASE_URL;
    }
    String trimmed = value.trim();
    if (!trimmed.contains("://")) {
      trimmed = "https://" + trimmed;
    }
    while (trimmed.endsWith("/")) {
      trimmed = trimmed.substring(0, trimmed.length() - 1);
    }
    return trimmed;
  }

  public int getCacheDurationMinutes() {
    return cacheDurationMinutes;
  }

  public void setCacheDurationMinutes(int cacheDurationMinutes) {
    this.cacheDurationMinutes = cacheDurationMinutes;
  }

  public boolean isDisableVulnerabilityCache() {
    return disableVulnerabilityCache;
  }

  public void setDisableVulnerabilityCache(boolean disableVulnerabilityCache) {
    this.disableVulnerabilityCache = disableVulnerabilityCache;
  }

  public String getMinimumSeverity() {
    return minimumSeverity;
  }

  public void setMinimumSeverity(String minimumSeverity) {
    this.minimumSeverity = minimumSeverity;
  }

  public List<String> getIgnoredCves() {
    return ignoredCves;
  }

  public void setIgnoredCves(List<String> ignoredCves) {
    this.ignoredCves = ignoredCves;
  }

  public List<VulnerabilitySource> getVulnerabilitySources() {
    if (vulnerabilitySources == null) {
      return VulnerabilitySource.defaults();
    }
    return vulnerabilitySources.stream().map(VulnerabilitySource::new).toList();
  }

  public void setVulnerabilitySources(List<VulnerabilitySource> vulnerabilitySources) {
    this.vulnerabilitySources =
        vulnerabilitySources == null
            ? null
            : vulnerabilitySources.stream().map(VulnerabilitySource::new).toList();
  }

  public boolean isAutoScanOnSync() {
    return autoScanOnSync;
  }

  public void setAutoScanOnSync(boolean autoScanOnSync) {
    this.autoScanOnSync = autoScanOnSync;
  }

  public boolean isAnalyzeOnProjectOpen() {
    return analyzeOnProjectOpen;
  }

  public void setAnalyzeOnProjectOpen(boolean analyzeOnProjectOpen) {
    this.analyzeOnProjectOpen = analyzeOnProjectOpen;
  }

  public boolean isMendEnabled() {
    return mendEnabled;
  }

  public void setMendEnabled(boolean mendEnabled) {
    this.mendEnabled = mendEnabled;
  }

  public String getMendBaseUrl() {
    return normalizeMendBaseUrl(mendBaseUrl);
  }

  public void setMendBaseUrl(String mendBaseUrl) {
    this.mendBaseUrl = normalizeMendBaseUrl(mendBaseUrl);
  }

  public String getMendEmail() {
    return mendEmail;
  }

  public void setMendEmail(String mendEmail) {
    this.mendEmail = mendEmail;
  }

  public String getMendOrgToken() {
    return mendOrgToken;
  }

  public void setMendOrgToken(String mendOrgToken) {
    this.mendOrgToken = mendOrgToken;
  }

  public String getMendProjectToken() {
    return mendProjectToken;
  }

  public void setMendProjectToken(String mendProjectToken) {
    this.mendProjectToken = mendProjectToken;
  }

  @NotNull
  @Override
  public VulnSpotterSettings getState() {
    return this;
  }

  @Override
  public void loadState(@NotNull VulnSpotterSettings state) {
    XmlSerializerUtil.copyBean(state, this);
  }
}
