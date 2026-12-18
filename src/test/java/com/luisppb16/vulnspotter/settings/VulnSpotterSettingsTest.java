/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.settings;

import static org.assertj.core.api.Assertions.assertThat;

import com.intellij.util.xmlb.XmlSerializer;
import com.luisppb16.vulnspotter.domain.model.VulnerabilitySource;
import java.util.List;
import org.jdom.Element;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("VulnSpotterSettings Test Suite")
class VulnSpotterSettingsTest {

  @Test
  @DisplayName("should_round_trip_a_custom_source_list")
  void shouldRoundTripCustomSources() {
    // Given
    VulnSpotterSettings settings = new VulnSpotterSettings();
    List<VulnerabilitySource> custom =
        List.of(
            new VulnerabilitySource(
                VulnerabilitySource.KEY_OSV, "OSV.dev", "https://osv.dev/vulnerability/{id}"),
            new VulnerabilitySource(
                "custom-1", "Snyk", "https://security.snyk.io/vuln?search={id}"));
    settings.setVulnerabilitySources(custom);

    // When
    Element element = XmlSerializer.serialize(settings);
    VulnSpotterSettings loaded = XmlSerializer.deserialize(element, VulnSpotterSettings.class);

    // Then
    assertThat(loaded.getVulnerabilitySources()).isEqualTo(custom);
  }

  @Test
  @DisplayName("should_return_the_defaults_when_the_config_has_no_source_list")
  void shouldReturnDefaultsWhenNotConfigured() {
    // Given
    VulnSpotterSettings settings = new VulnSpotterSettings();

    // When
    Element element = XmlSerializer.serialize(settings);
    VulnSpotterSettings loaded = XmlSerializer.deserialize(element, VulnSpotterSettings.class);

    // Then
    assertThat(element.getText()).doesNotContain("vulnerabilitySources");
    assertThat(loaded.getVulnerabilitySources()).isEqualTo(VulnerabilitySource.defaults());
  }

  @Test
  @DisplayName("should_persist_an_explicitly_empty_source_list")
  void shouldPersistAnEmptySourceList() {
    // Given
    VulnSpotterSettings settings = new VulnSpotterSettings();
    settings.setVulnerabilitySources(List.of());

    // When
    Element element = XmlSerializer.serialize(settings);
    VulnSpotterSettings loaded = XmlSerializer.deserialize(element, VulnSpotterSettings.class);

    // Then
    assertThat(loaded.getVulnerabilitySources()).isEmpty();
  }
}
