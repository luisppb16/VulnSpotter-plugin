/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.settings;

import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.options.Configurable;
import com.intellij.openapi.options.ConfigurationException;
import com.intellij.ui.components.JBCheckBox;
import com.intellij.ui.components.JBLabel;
import com.intellij.ui.components.JBPasswordField;
import com.intellij.ui.components.JBScrollPane;
import com.intellij.ui.components.JBTextArea;
import com.intellij.ui.components.JBTextField;
import com.intellij.ui.table.JBTable;
import com.intellij.util.ui.FormBuilder;
import com.intellij.util.ui.JBUI;
import com.luisppb16.vulnspotter.domain.model.VulnerabilitySource;
import com.luisppb16.vulnspotter.infrastructure.mend.MendCredentials;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.io.Serial;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Executor;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JSpinner;
import javax.swing.SpinnerNumberModel;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import org.jetbrains.annotations.Nls;
import org.jetbrains.annotations.Nullable;
import org.jetbrains.annotations.VisibleForTesting;

/** Settings page (Settings | Tools | VulnSpotter) backed by {@link VulnSpotterSettings}. */
public class VulnSpotterConfigurable implements Configurable {

  private final Executor credentialWriter;
  private JBCheckBox autoScanCheckBox;
  private JSpinner cacheSpinner;
  private JBCheckBox disableCacheCheckBox;
  private JComboBox<String> minimumSeverityCombo;
  private JBTextArea ignoredCvesArea;
  private JBTable sourcesTable;
  private SourcesTableModel sourcesModel;
  private JBCheckBox analyzeOnOpenCheckBox;
  private JBCheckBox mendEnabledCheckBox;
  private JBTextField mendBaseUrlField;
  private JBTextField mendEmailField;
  private JBPasswordField mendUserKeyField;
  private JBTextField mendOrgTokenField;
  private JBTextField mendProjectTokenField;
  private boolean userKeyEdited;
  private boolean resetting;

  public VulnSpotterConfigurable() {
    this(runnable -> ApplicationManager.getApplication().executeOnPooledThread(runnable));
  }

  @VisibleForTesting
  VulnSpotterConfigurable(Executor credentialWriter) {
    this.credentialWriter = credentialWriter;
  }

  private static String normalized(String value, String fallback) {
    return value == null || value.isBlank() ? fallback : value.trim();
  }

  @Override
  public @Nls(capitalization = Nls.Capitalization.Title) String getDisplayName() {
    return "VulnSpotter";
  }

  @Override
  public @Nullable JComponent createComponent() {
    autoScanCheckBox = new JBCheckBox("Automatically scan after project sync");
    analyzeOnOpenCheckBox = new JBCheckBox("Automatically analyze on project open");
    analyzeOnOpenCheckBox.setSelected(false);
    cacheSpinner = new JSpinner(new SpinnerNumberModel(60, 5, 24 * 60, 5));
    disableCacheCheckBox =
        new JBCheckBox(
            "Disable vulnerability caching (every scan queries OSV.dev and Mend.io directly)");
    JBLabel disableCacheHint =
        new JBLabel(
            "When enabled, every scan queries OSV.dev (and Mend.io when configured) directly and"
                + " nothing is stored on disk. Advisory details already downloaded stay in memory"
                + " for the session and are revalidated against OSV's modified stamp on each"
                + " scan.");
    disableCacheHint.setForeground(JBUI.CurrentTheme.ContextHelp.FOREGROUND);
    disableCacheCheckBox.addItemListener(
        e -> cacheSpinner.setEnabled(!disableCacheCheckBox.isSelected()));
    minimumSeverityCombo = new JComboBox<>(new String[] {"LOW", "MEDIUM", "HIGH", "CRITICAL"});
    ignoredCvesArea = new JBTextArea(6, 40);
    JBScrollPane ignoredScroll = new JBScrollPane(ignoredCvesArea);

    JBLabel ignoredHint =
        new JBLabel(
            "One vulnerability id per line (CVE-..., GHSA-...). Matching ids and aliases are"
                + " hidden from results.");
    ignoredHint.setForeground(JBUI.CurrentTheme.ContextHelp.FOREGROUND);

    sourcesModel = new SourcesTableModel(VulnerabilitySource.defaults());
    sourcesTable = new JBTable(sourcesModel);
    sourcesTable.setName("vulnerabilitySourcesTable");
    sourcesTable.setFillsViewportHeight(true);
    sourcesTable.getTableHeader().setReorderingAllowed(false);
    sourcesTable.getColumnModel().getColumn(0).setPreferredWidth(140);
    sourcesTable.getColumnModel().getColumn(1).setPreferredWidth(420);
    sourcesTable.putClientProperty("terminateEditOnFocusLost", Boolean.TRUE);
    JBScrollPane sourcesScroll = new JBScrollPane(sourcesTable);
    sourcesScroll.setPreferredSize(JBUI.size(600, 120));

    JButton addSourceButton = new JButton("Add");
    addSourceButton.setName("addVulnerabilitySource");
    addSourceButton.addActionListener(e -> addSource());
    JButton removeSourceButton = new JButton("Remove");
    removeSourceButton.setName("removeVulnerabilitySource");
    removeSourceButton.addActionListener(e -> removeSelectedSources());
    JButton restoreSourcesButton = new JButton("Restore defaults");
    restoreSourcesButton.setName("restoreVulnerabilitySources");
    restoreSourcesButton.addActionListener(
        e -> sourcesModel.setSources(VulnerabilitySource.defaults()));
    JPanel sourceButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
    sourceButtons.add(addSourceButton);
    sourceButtons.add(removeSourceButton);
    sourceButtons.add(restoreSourcesButton);
    JPanel sourcesPanel = new JPanel(new BorderLayout(0, 6));
    sourcesPanel.add(sourcesScroll, BorderLayout.CENTER);
    sourcesPanel.add(sourceButtons, BorderLayout.SOUTH);

    JBLabel sourcesHint =
        new JBLabel(
            "Pages opened when you search a CVE. {id} is the advisory id and {cve} its first CVE"
                + " alias; links open in your browser and never send project data.");
    sourcesHint.setForeground(JBUI.CurrentTheme.ContextHelp.FOREGROUND);

    mendEnabledCheckBox =
        new JBCheckBox("Enable Mend.io scanning (merge Mend project alerts with OSV.dev)");
    mendEnabledCheckBox.setName("mendEnabled");
    mendBaseUrlField = new JBTextField(40);
    mendBaseUrlField.setName("mendBaseUrl");
    mendEmailField = new JBTextField(40);
    mendEmailField.setName("mendEmail");
    mendUserKeyField = new JBPasswordField();
    mendUserKeyField.setName("mendUserKey");
    mendUserKeyField
        .getDocument()
        .addDocumentListener(
            new DocumentListener() {
              @Override
              public void insertUpdate(DocumentEvent e) {
                onUserKeyChanged();
              }

              @Override
              public void removeUpdate(DocumentEvent e) {
                onUserKeyChanged();
              }

              @Override
              public void changedUpdate(DocumentEvent e) {
                onUserKeyChanged();
              }
            });
    mendOrgTokenField = new JBTextField(40);
    mendOrgTokenField.setName("mendOrgToken");
    mendProjectTokenField = new JBTextField(40);
    mendProjectTokenField.setName("mendProjectToken");

    JBLabel mendHint =
        new JBLabel(
            "Optional. The project must already exist and be scanned in Mend; VulnSpotter reads"
                + " its security alerts and merges them with OSV.dev results. No dependency data"
                + " is sent to Mend.");
    mendHint.setForeground(JBUI.CurrentTheme.ContextHelp.FOREGROUND);
    JBLabel userKeyHint =
        new JBLabel(
            "Leave the user key blank to keep the stored value; enter a new value to replace it"
                + " (clear it to remove). It is stored in the IDE password safe.");
    userKeyHint.setForeground(JBUI.CurrentTheme.ContextHelp.FOREGROUND);
    JBLabel orgTokenHint =
        new JBLabel(
            "Organization UUID or API key. Optional when the account belongs to a single"
                + " organization.");
    orgTokenHint.setForeground(JBUI.CurrentTheme.ContextHelp.FOREGROUND);

    return FormBuilder.createFormBuilder()
        .addComponent(autoScanCheckBox)
        .addComponent(analyzeOnOpenCheckBox)
        .addComponent(disableCacheCheckBox)
        .addComponent(disableCacheHint)
        .addLabeledComponent("Result cache duration (minutes):", cacheSpinner)
        .addLabeledComponent("Minimum severity to report:", minimumSeverityCombo)
        .addLabeledComponent("Ignored vulnerability ids:", ignoredScroll, true)
        .addComponent(ignoredHint)
        .addSeparator()
        .addComponent(new JBLabel("CVE sources"))
        .addComponent(sourcesPanel)
        .addComponent(sourcesHint)
        .addSeparator()
        .addComponent(new JBLabel("Mend.io (optional)"))
        .addComponent(mendEnabledCheckBox)
        .addLabeledComponent("Base URL:", mendBaseUrlField)
        .addLabeledComponent("Email:", mendEmailField)
        .addLabeledComponent("User key:", mendUserKeyField)
        .addLabeledComponent("Organization token:", mendOrgTokenField)
        .addComponent(orgTokenHint)
        .addLabeledComponent("Project token:", mendProjectTokenField)
        .addComponent(mendHint)
        .addComponent(userKeyHint)
        .addComponentFillVertically(new JPanel(), 0)
        .getPanel();
  }

  @Override
  public boolean isModified() {
    VulnSpotterSettings settings = VulnSpotterSettings.getInstance();
    commitSourceEdits();
    return settings.isAutoScanOnSync() != autoScanCheckBox.isSelected()
        || settings.isAnalyzeOnProjectOpen() != analyzeOnOpenCheckBox.isSelected()
        || settings.getCacheDurationMinutes() != (Integer) cacheSpinner.getValue()
        || settings.isDisableVulnerabilityCache() != disableCacheCheckBox.isSelected()
        || !settings.getMinimumSeverity().equals(minimumSeverityCombo.getSelectedItem())
        || !settings.getIgnoredCves().equals(parseIgnoredCves())
        || !Objects.equals(settings.getVulnerabilitySources(), sourcesModel.getSources())
        || settings.isMendEnabled() != mendEnabledCheckBox.isSelected()
        || !normalized(settings.getMendBaseUrl(), VulnSpotterSettings.DEFAULT_MEND_BASE_URL)
            .equals(
                normalized(mendBaseUrlField.getText(), VulnSpotterSettings.DEFAULT_MEND_BASE_URL))
        || !normalized(settings.getMendEmail(), "").equals(normalized(mendEmailField.getText(), ""))
        || !normalized(settings.getMendOrgToken(), "")
            .equals(normalized(mendOrgTokenField.getText(), ""))
        || !normalized(settings.getMendProjectToken(), "")
            .equals(normalized(mendProjectTokenField.getText(), ""))
        || userKeyEdited;
  }

  @Override
  public void apply() throws ConfigurationException {
    commitSourceEdits();
    List<VulnerabilitySource> sources = validatedSources();
    VulnSpotterSettings settings = VulnSpotterSettings.getInstance();
    settings.setVulnerabilitySources(
        sources.equals(VulnerabilitySource.defaults()) ? null : sources);
    settings.setAutoScanOnSync(autoScanCheckBox.isSelected());
    settings.setAnalyzeOnProjectOpen(analyzeOnOpenCheckBox.isSelected());
    settings.setCacheDurationMinutes((Integer) cacheSpinner.getValue());
    settings.setDisableVulnerabilityCache(disableCacheCheckBox.isSelected());
    settings.setMinimumSeverity((String) minimumSeverityCombo.getSelectedItem());
    settings.setIgnoredCves(parseIgnoredCves());
    settings.setMendEnabled(mendEnabledCheckBox.isSelected());
    settings.setMendBaseUrl(
        normalized(mendBaseUrlField.getText(), VulnSpotterSettings.DEFAULT_MEND_BASE_URL));
    settings.setMendEmail(normalized(mendEmailField.getText(), ""));
    settings.setMendOrgToken(normalized(mendOrgTokenField.getText(), ""));
    settings.setMendProjectToken(normalized(mendProjectTokenField.getText(), ""));

    if (userKeyEdited) {
      char[] password = mendUserKeyField.getPassword();
      String userKey = new String(password);
      Arrays.fill(password, '\0');
      MendCredentials.cacheUserKey(userKey);
      credentialWriter.execute(() -> MendCredentials.persistUserKey(userKey));
      setUserKeyText("");
      userKeyEdited = false;
    }
  }

  @Override
  public void reset() {
    VulnSpotterSettings settings = VulnSpotterSettings.getInstance();
    autoScanCheckBox.setSelected(settings.isAutoScanOnSync());
    analyzeOnOpenCheckBox.setSelected(settings.isAnalyzeOnProjectOpen());
    cacheSpinner.setValue(settings.getCacheDurationMinutes());
    disableCacheCheckBox.setSelected(settings.isDisableVulnerabilityCache());
    minimumSeverityCombo.setSelectedItem(settings.getMinimumSeverity());
    ignoredCvesArea.setText(String.join("\n", settings.getIgnoredCves()));
    sourcesModel.setSources(settings.getVulnerabilitySources());
    mendEnabledCheckBox.setSelected(settings.isMendEnabled());
    mendBaseUrlField.setText(
        normalized(settings.getMendBaseUrl(), VulnSpotterSettings.DEFAULT_MEND_BASE_URL));
    mendEmailField.setText(normalized(settings.getMendEmail(), ""));
    mendOrgTokenField.setText(normalized(settings.getMendOrgToken(), ""));
    mendProjectTokenField.setText(normalized(settings.getMendProjectToken(), ""));
    setUserKeyText("");
    userKeyEdited = false;
  }

  @Override
  public void disposeUIResources() {
    autoScanCheckBox = null;
    cacheSpinner = null;
    disableCacheCheckBox = null;
    minimumSeverityCombo = null;
    ignoredCvesArea = null;
    sourcesTable = null;
    sourcesModel = null;
    analyzeOnOpenCheckBox = null;
    mendEnabledCheckBox = null;
    mendBaseUrlField = null;
    mendEmailField = null;
    mendUserKeyField = null;
    mendOrgTokenField = null;
    mendProjectTokenField = null;
    userKeyEdited = false;
    resetting = false;
  }

  private void onUserKeyChanged() {
    if (!resetting) {
      userKeyEdited = true;
    }
  }

  private void setUserKeyText(String value) {
    resetting = true;
    try {
      mendUserKeyField.setText(value);
    } finally {
      resetting = false;
    }
  }

  private void addSource() {
    sourcesModel.addRow();
    int row = sourcesModel.getRowCount() - 1;
    sourcesTable.setRowSelectionInterval(row, row);
    sourcesTable.scrollRectToVisible(sourcesTable.getCellRect(row, 0, true));
  }

  private void removeSelectedSources() {
    sourcesModel.removeRows(sourcesTable.getSelectedRows());
  }

  private List<VulnerabilitySource> validatedSources() throws ConfigurationException {
    List<VulnerabilitySource> sources = sourcesModel.getSources();
    for (int row = 0; row < sources.size(); row++) {
      String error = sources.get(row).validationError();
      if (error != null) {
        throw new ConfigurationException("Source #" + (row + 1) + ": " + error);
      }
    }
    return sources;
  }

  private void commitSourceEdits() {
    if (sourcesTable != null && sourcesTable.isEditing()) {
      sourcesTable.getCellEditor().stopCellEditing();
    }
  }

  private List<String> parseIgnoredCves() {
    return Arrays.stream(ignoredCvesArea.getText().split("\\R"))
        .map(String::trim)
        .filter(s -> !s.isEmpty())
        .toList();
  }

  private static final class SourcesTableModel extends AbstractTableModel {

    @Serial private static final long serialVersionUID = 1L;

    private static final String[] COLUMNS = {"Name", "URL template"};

    private final transient List<VulnerabilitySource> sources = new ArrayList<>();

    SourcesTableModel(List<VulnerabilitySource> initial) {
      setSources(initial);
    }

    @Override
    public int getRowCount() {
      return sources.size();
    }

    @Override
    public int getColumnCount() {
      return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
      return COLUMNS[column];
    }

    @Override
    public boolean isCellEditable(int row, int column) {
      return true;
    }

    @Override
    public Object getValueAt(int row, int column) {
      VulnerabilitySource source = sources.get(row);
      return column == 0 ? source.getName() : source.getUrlTemplate();
    }

    @Override
    public void setValueAt(Object value, int row, int column) {
      VulnerabilitySource source = sources.get(row);
      String text = value == null ? "" : value.toString();
      if (column == 0) {
        source.setName(text);
      } else {
        source.setUrlTemplate(text);
      }
      fireTableCellUpdated(row, column);
    }

    List<VulnerabilitySource> getSources() {
      return sources.stream().map(VulnerabilitySource::new).toList();
    }

    void setSources(List<VulnerabilitySource> values) {
      sources.clear();
      if (values != null) {
        values.forEach(source -> sources.add(new VulnerabilitySource(source)));
      }
      fireTableDataChanged();
    }

    void addRow() {
      sources.add(new VulnerabilitySource("custom-" + UUID.randomUUID(), "", ""));
      fireTableRowsInserted(sources.size() - 1, sources.size() - 1);
    }

    void removeRows(int[] rows) {
      int[] sorted = rows.clone();
      Arrays.sort(sorted);
      for (int i = sorted.length - 1; i >= 0; i--) {
        if (sorted[i] >= 0 && sorted[i] < sources.size()) {
          sources.remove(sorted[i]);
        }
      }
      fireTableDataChanged();
    }
  }
}
