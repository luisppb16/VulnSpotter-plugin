/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.infrastructure.mend;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;

final class MendModels {

  private MendModels() {}

  @JsonInclude(JsonInclude.Include.NON_NULL)
  record LoginRequest(String email, String orgToken, String userKey) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record LoginResponse(SessionPayload retVal) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record SessionPayload(String jwtToken, String refreshToken, String orgUuid) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record AlertsResponse(AdditionalData additionalData, List<Alert> retVal) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record AdditionalData(String totalItems, @JsonProperty("isLastPage") String isLastPage) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record Alert(
      String uuid,
      String name,
      String type,
      AlertInfo alertInfo,
      Component component,
      Vulnerability vulnerability,
      TopFix topFix) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record AlertInfo(String status) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record Component(
      String uuid,
      String name,
      String groupId,
      String artifactId,
      String version,
      String componentType,
      String libraryType,
      Boolean directDependency) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record Vulnerability(
      String name,
      String type,
      String description,
      Double score,
      String severity,
      String publishDate,
      String modifiedDate,
      List<Scoring> vulnerabilityScoring,
      List<Reference> references) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record Scoring(Double score, String severity, String type, String scoreMetadataVector) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record Reference(String value, String source, String url) {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  record TopFix(
      String type,
      String url,
      String fixResolution,
      String minimalFixVersionFromExtraData,
      String vulnerability) {}
}
