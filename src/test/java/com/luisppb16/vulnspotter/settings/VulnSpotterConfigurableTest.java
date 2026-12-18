/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.settings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.intellij.openapi.options.ConfigurationException;
import com.intellij.ui.components.JBCheckBox;
import com.intellij.ui.components.JBPasswordField;
import com.intellij.ui.components.JBTextField;
import com.intellij.ui.table.JBTable;
import com.luisppb16.vulnspotter.domain.model.VulnerabilitySource;
import com.luisppb16.vulnspotter.infrastructure.mend.MendCredentials;
import java.awt.Component;
import java.awt.Container;
import java.util.List;
import javax.swing.JButton;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
@DisplayName("VulnSpotterConfigurable Test Suite")
class VulnSpotterConfigurableTest {

  private VulnSpotterSettings settings;
  private MockedStatic<VulnSpotterSettings> settingsMock;
  private VulnSpotterConfigurable configurable;

  @BeforeEach
  void setUp() {
    settings = mock(VulnSpotterSettings.class);
    settingsMock = mockStatic(VulnSpotterSettings.class);
    settingsMock.when(VulnSpotterSettings::getInstance).thenReturn(settings);

    // Given: settings holding the same values the UI defaults to.
    when(settings.isAutoScanOnSync()).thenReturn(false);
    when(settings.isAnalyzeOnProjectOpen()).thenReturn(true);
    when(settings.getCacheDurationMinutes()).thenReturn(60);
    when(settings.isDisableVulnerabilityCache()).thenReturn(false);
    when(settings.getMinimumSeverity()).thenReturn("LOW");
    when(settings.getIgnoredCves()).thenReturn(List.of());
    when(settings.getVulnerabilitySources()).thenReturn(VulnerabilitySource.defaults());

    configurable = new VulnSpotterConfigurable();
  }

  @AfterEach
  void tearDown() {
    settingsMock.close();
  }

  @Test
  @DisplayName("should_not_be_modified_when_settings_match_ui_defaults")
  void shouldNotBeModifiedWhenSettingsMatchUiDefaults() {
    // Given: settings with default values and a freshly built, reset form.
    configurable.createComponent();
    configurable.reset();

    // When
    boolean modified = configurable.isModified();

    // Then
    assertThat(modified).isFalse();
  }

  @Test
  @DisplayName("should_detect_and_apply_changed_analyze_on_project_open")
  void shouldDetectAndApplyChangedAnalyzeOnProjectOpen() throws Exception {
    // Given: settings say on but the fresh form starts unchecked (the new factory default).
    when(settings.isAnalyzeOnProjectOpen()).thenReturn(true);
    configurable.createComponent();

    // When
    boolean modified = configurable.isModified();
    configurable.apply();

    // Then: the form stores its own (unchecked) state over the changed setting.
    assertThat(modified).isTrue();
    verify(settings).setAnalyzeOnProjectOpen(false);
  }

  @Test
  @DisplayName("should_survive_recreate_component_after_dispose")
  void shouldSurviveRecreateComponentAfterDispose() {
    // Given: a disposed form.
    configurable.createComponent();
    configurable.disposeUIResources();

    // When: the form is rebuilt and queried again.
    // Then: no stale state leaks and nothing throws.
    assertThatCode(
            () -> {
              configurable.createComponent();
              configurable.isModified();
            })
        .doesNotThrowAnyException();
  }

  @Test
  @DisplayName("should_detect_and_apply_changed_disable_vulnerability_cache")
  void shouldDetectAndApplyChangedDisableVulnerabilityCache() throws Exception {
    // Given: the stored value is off but the form checkbox is ticked.
    Container component = configurable.createComponent();
    assertThat(component).isNotNull();
    JBCheckBox disableCacheCheckBox = findDisableCacheCheckBox(component);
    assertThat(disableCacheCheckBox).isNotNull();
    disableCacheCheckBox.setSelected(true);

    // When
    boolean modified = configurable.isModified();
    configurable.apply();

    // Then
    assertThat(modified).isTrue();
    verify(settings).setDisableVulnerabilityCache(true);
  }

  @Test
  @DisplayName("should_reset_disable_vulnerability_cache_from_stored_value")
  void shouldResetDisableVulnerabilityCacheFromStoredValue() {
    // Given: a stored on-value and a freshly built form whose checkbox starts unchecked.
    when(settings.isDisableVulnerabilityCache()).thenReturn(true);
    Container component = configurable.createComponent();
    assertThat(component).isNotNull();
    JBCheckBox disableCacheCheckBox = findDisableCacheCheckBox(component);
    assertThat(disableCacheCheckBox).isNotNull();
    assertThat(disableCacheCheckBox.isSelected()).isFalse();

    // When
    configurable.reset();

    // Then: the checkbox mirrors the stored value and the form reports no pending change.
    assertThat(disableCacheCheckBox.isSelected()).isTrue();
    assertThat(configurable.isModified()).isFalse();
  }

  @Test
  @DisplayName("should_detect_and_apply_changed_mend_settings")
  void shouldDetectAndApplyChangedMendSettings() throws Exception {
    // Given
    when(settings.getMendBaseUrl()).thenReturn(VulnSpotterSettings.DEFAULT_MEND_BASE_URL);
    when(settings.getMendEmail()).thenReturn("");
    when(settings.getMendOrgToken()).thenReturn("");
    when(settings.getMendProjectToken()).thenReturn("");
    Container component = configurable.createComponent();
    configurable.reset();

    JBCheckBox enabled = (JBCheckBox) findComponent(component, "mendEnabled");
    JBTextField email = (JBTextField) findComponent(component, "mendEmail");
    JBTextField projectToken = (JBTextField) findComponent(component, "mendProjectToken");
    assertThat(enabled).isNotNull();
    assertThat(email).isNotNull();
    assertThat(projectToken).isNotNull();

    // When
    enabled.setSelected(true);
    email.setText("user@example.com");
    projectToken.setText("project-1");
    boolean modified = configurable.isModified();
    configurable.apply();

    // Then
    assertThat(modified).isTrue();
    verify(settings).setMendEnabled(true);
    verify(settings).setMendEmail("user@example.com");
    verify(settings).setMendProjectToken("project-1");
  }

  @Test
  @DisplayName("should_reset_mend_fields_from_stored_values")
  void shouldResetMendFieldsFromStoredValues() {
    // Given
    when(settings.isMendEnabled()).thenReturn(true);
    when(settings.getMendBaseUrl()).thenReturn("https://mend.example");
    when(settings.getMendEmail()).thenReturn("user@example.com");
    when(settings.getMendOrgToken()).thenReturn("org-token");
    when(settings.getMendProjectToken()).thenReturn("project-token");
    Container component = configurable.createComponent();

    // When
    configurable.reset();

    // Then
    assertThat(((JBCheckBox) findComponent(component, "mendEnabled")).isSelected()).isTrue();
    assertThat(((JBTextField) findComponent(component, "mendBaseUrl")).getText())
        .isEqualTo("https://mend.example");
    assertThat(((JBTextField) findComponent(component, "mendEmail")).getText())
        .isEqualTo("user@example.com");
    assertThat(((JBTextField) findComponent(component, "mendOrgToken")).getText())
        .isEqualTo("org-token");
    assertThat(((JBTextField) findComponent(component, "mendProjectToken")).getText())
        .isEqualTo("project-token");
    assertThat(configurable.isModified()).isFalse();
  }

  @Test
  @DisplayName("should_store_user_key_asynchronously_when_edited")
  void shouldStoreUserKeyAsynchronouslyWhenEdited() throws Exception {
    // Given
    VulnSpotterConfigurable testConfigurable = new VulnSpotterConfigurable(Runnable::run);
    try (MockedStatic<MendCredentials> credentials = mockStatic(MendCredentials.class)) {
      Container component = testConfigurable.createComponent();
      testConfigurable.reset();
      JBPasswordField userKey = (JBPasswordField) findComponent(component, "mendUserKey");

      // When
      userKey.setText("secret-key");
      boolean modified = testConfigurable.isModified();
      testConfigurable.apply();

      // Then
      assertThat(modified).isTrue();
      credentials.verify(() -> MendCredentials.cacheUserKey("secret-key"));
      credentials.verify(() -> MendCredentials.persistUserKey("secret-key"));
      assertThat(testConfigurable.isModified()).isFalse();
      assertThat(userKey.getPassword()).isEmpty();
    }
  }

  @Test
  @DisplayName("should_not_touch_the_password_safe_when_the_key_is_untouched")
  void shouldNotTouchPasswordSafeWhenKeyIsUntouched() throws Exception {
    // Given
    try (MockedStatic<MendCredentials> credentials = mockStatic(MendCredentials.class)) {
      configurable.createComponent();
      configurable.reset();

      // When
      configurable.isModified();
      configurable.apply();

      // Then
      credentials.verify(MendCredentials::loadUserKey, never());
      credentials.verify(() -> MendCredentials.cacheUserKey(any()), never());
      credentials.verify(() -> MendCredentials.persistUserKey(any()), never());
    }
  }

  @Test
  @DisplayName("should_detect_and_apply_an_edited_source")
  void shouldDetectAndApplyAnEditedSource() throws Exception {
    // Given
    Container component = configurable.createComponent();
    configurable.reset();
    JBTable table = findSourcesTable(component);
    assertThat(table).isNotNull();

    // When
    table.setValueAt("Custom NVD", 0, 0);
    boolean modified = configurable.isModified();
    configurable.apply();

    // Then
    assertThat(modified).isTrue();
    verify(settings)
        .setVulnerabilitySources(
            argThat(
                sources -> sources.size() == 4 && "Custom NVD".equals(sources.get(0).getName())));
  }

  @Test
  @DisplayName("should_add_and_remove_source_rows")
  void shouldAddAndRemoveSourceRows() {
    // Given
    Container component = configurable.createComponent();
    configurable.reset();
    JBTable table = findSourcesTable(component);
    JButton add = (JButton) findComponent(component, "addVulnerabilitySource");
    JButton remove = (JButton) findComponent(component, "removeVulnerabilitySource");
    assertThat(table).isNotNull();
    assertThat(add).isNotNull();
    assertThat(remove).isNotNull();

    // When / Then
    add.doClick();
    assertThat(table.getRowCount()).isEqualTo(5);

    table.setRowSelectionInterval(4, 4);
    remove.doClick();
    assertThat(table.getRowCount()).isEqualTo(4);
  }

  @Test
  @DisplayName("should_restore_defaults_as_the_dynamic_default_list")
  void shouldRestoreDefaultsAsDynamicDefaults() throws Exception {
    // Given: a single custom source stored in the settings.
    when(settings.getVulnerabilitySources())
        .thenReturn(
            List.of(
                new VulnerabilitySource(
                    "custom-1", "Snyk", "https://security.snyk.io/vuln?search={id}")));
    Container component = configurable.createComponent();
    configurable.reset();
    JBTable table = findSourcesTable(component);
    assertThat(table).isNotNull();
    assertThat(table.getRowCount()).isEqualTo(1);

    // When
    JButton restore = (JButton) findComponent(component, "restoreVulnerabilitySources");
    assertThat(restore).isNotNull();
    restore.doClick();
    boolean modified = configurable.isModified();
    configurable.apply();

    // Then: the defaults are saved as null so future default changes still apply.
    assertThat(table.getRowCount()).isEqualTo(4);
    assertThat(modified).isTrue();
    verify(settings).setVulnerabilitySources(null);
  }

  @Test
  @DisplayName("should_reject_an_invalid_source_on_apply")
  void shouldRejectAnInvalidSourceOnApply() {
    // Given: the first source loses its placeholder.
    Container component = configurable.createComponent();
    configurable.reset();
    JBTable table = findSourcesTable(component);
    assertThat(table).isNotNull();
    table.setValueAt("https://example.com/no-placeholder", 0, 1);

    // When / Then
    assertThatThrownBy(configurable::apply)
        .isInstanceOf(ConfigurationException.class)
        .hasMessageContaining("Source #1")
        .hasMessageContaining("{id}");
  }

  @Test
  @DisplayName("should_reset_sources_from_the_stored_value")
  void shouldResetSourcesFromStoredValue() {
    // Given
    when(settings.getVulnerabilitySources())
        .thenReturn(
            List.of(
                new VulnerabilitySource(
                    "custom-1", "Snyk", "https://security.snyk.io/vuln?search={id}")));

    // When
    Container component = configurable.createComponent();
    configurable.reset();
    JBTable table = findSourcesTable(component);

    // Then
    assertThat(table).isNotNull();
    assertThat(table.getRowCount()).isEqualTo(1);
    assertThat(table.getValueAt(0, 0)).isEqualTo("Snyk");
    assertThat(table.getValueAt(0, 1)).isEqualTo("https://security.snyk.io/vuln?search={id}");
  }

  private JBTable findSourcesTable(Container container) {
    Component component = findComponent(container, "vulnerabilitySourcesTable");
    return component instanceof JBTable table ? table : null;
  }

  private Component findComponent(Container container, String name) {
    for (Component component : container.getComponents()) {
      if (name.equals(component.getName())) {
        return component;
      }
      if (component instanceof Container child) {
        Component found = findComponent(child, name);
        if (found != null) {
          return found;
        }
      }
    }
    return null;
  }

  private JBCheckBox findDisableCacheCheckBox(Container container) {
    for (Component component : container.getComponents()) {
      if (component instanceof JBCheckBox box
          && box.getText().startsWith("Disable vulnerability caching")) {
        return box;
      }
      if (component instanceof Container child) {
        JBCheckBox found = findDisableCacheCheckBox(child);
        if (found != null) {
          return found;
        }
      }
    }
    return null;
  }
}
