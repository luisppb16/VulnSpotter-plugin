/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.infrastructure.mend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.intellij.util.io.HttpRequests;
import com.intellij.util.io.RequestBuilder;
import com.luisppb16.vulnspotter.domain.model.Ecosystem;
import com.luisppb16.vulnspotter.domain.model.OsvPackage;
import com.luisppb16.vulnspotter.domain.model.OsvVulnerability;
import com.luisppb16.vulnspotter.domain.model.PackageKey;
import com.luisppb16.vulnspotter.infrastructure.mend.MendClient.MendConfigurationException;
import com.luisppb16.vulnspotter.infrastructure.mend.MendClient.MendScanOutcome;
import com.luisppb16.vulnspotter.settings.VulnSpotterSettings;
import com.luisppb16.vulnspotter.testsupport.DirectExecutorService;
import java.io.IOException;
import java.net.URLConnection;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
@DisplayName("MendClient Test Suite")
class MendClientTest {

  private static final String LOGIN_JSON =
      "{\"retVal\":{\"jwtToken\":\"jwt-1\",\"refreshToken\":\"refresh-1\"}}";

  private static final String ALERTS_JSON =
      """
      {
        "additionalData": {"totalItems": "1", "isLastPage": "true"},
        "retVal": [
          {
            "uuid": "alert-1",
            "alertInfo": {"status": "ACTIVE"},
            "component": {
              "uuid": "component-1",
              "name": "lib",
              "groupId": "org.example",
              "artifactId": "lib",
              "version": "1.0.0",
              "componentType": "Library",
              "libraryType": "MAVEN_ARTIFACT"
            },
            "vulnerability": {
              "name": "CVE-2024-0001",
              "type": "CVE",
              "description": "A problem",
              "score": 7.5,
              "severity": "HIGH",
              "publishDate": "2024-01-01T00:00:00Z",
              "modifiedDate": "2024-01-02T00:00:00Z",
              "vulnerabilityScoring": [
                {
                  "score": 7.5,
                  "severity": "HIGH",
                  "type": "CVSS_3",
                  "scoreMetadataVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
                }
              ],
              "references": [{"url": "https://example.com/advisory"}]
            },
            "topFix": {
              "vulnerability": "CVE-2024-0001",
              "type": "UPGRADE_VERSION",
              "url": "https://example.com/fix",
              "fixResolution": "1.0.1"
            }
          }
        ]
      }
      """;

  private static final String ALERTS_PAGE_1 =
      """
      {
        "additionalData": {"totalItems": "2", "isLastPage": "false"},
        "retVal": [
          {
            "alertInfo": {"status": "ACTIVE"},
            "component": {
              "name": "lib",
              "groupId": "org.example",
              "artifactId": "lib",
              "version": "1.0.0",
              "libraryType": "MAVEN_ARTIFACT"
            },
            "vulnerability": {"name": "CVE-2024-0001", "type": "CVE", "description": "one"}
          }
        ]
      }
      """;

  private static final String ALERTS_PAGE_2 =
      """
      {
        "additionalData": {"totalItems": "2", "isLastPage": "true"},
        "retVal": [
          {
            "alertInfo": {"status": "ACTIVE"},
            "component": {
              "name": "lib",
              "groupId": "org.example",
              "artifactId": "lib",
              "version": "1.0.0",
              "libraryType": "MAVEN_ARTIFACT"
            },
            "vulnerability": {"name": "CVE-2024-0002", "type": "CVE", "description": "two"}
          }
        ]
      }
      """;

  private final OsvPackage pkg = new OsvPackage("org.example:lib", Ecosystem.MAVEN, "1.0.0");

  private ExecutorService executorService;
  private MendClient client;
  private VulnSpotterSettings settings;
  private MockedStatic<HttpRequests> httpRequests;
  private MockedStatic<VulnSpotterSettings> settingsMock;
  private MockedStatic<MendCredentials> credentialsMock;

  private static HttpRequests.Request request(URLConnection connection, String response)
      throws IOException {
    HttpRequests.Request request = mock(HttpRequests.Request.class);
    when(request.getConnection()).thenReturn(connection);
    when(request.readString()).thenReturn(response);
    return request;
  }

  private static RequestBuilder builder(HttpRequests.Request request) throws IOException {
    RequestBuilder builder = mock(RequestBuilder.class);
    when(builder.connectTimeout(anyInt())).thenReturn(builder);
    when(builder.readTimeout(anyInt())).thenReturn(builder);
    when(builder.connect(any()))
        .thenAnswer(invocation -> {
          HttpRequests.RequestProcessor<?> processor = invocation.getArgument(0);
          return processor.process(request);
        });
    return builder;
  }

  @BeforeEach
  void setUp() {
    executorService = new DirectExecutorService();
    client = new MendClient(executorService);
    settings = mock(VulnSpotterSettings.class);

    settingsMock = mockStatic(VulnSpotterSettings.class);
    settingsMock.when(VulnSpotterSettings::getInstance).thenReturn(settings);
    settingsMock
        .when(() -> VulnSpotterSettings.normalizeMendBaseUrl(anyString()))
        .thenAnswer(invocation -> invocation.getArgument(0));

    credentialsMock = mockStatic(MendCredentials.class);
    credentialsMock.when(MendCredentials::loadUserKey).thenReturn("user-key");

    httpRequests = mockStatic(HttpRequests.class);

    when(settings.isMendEnabled()).thenReturn(true);
    when(settings.getMendBaseUrl()).thenReturn("https://api.test");
    when(settings.getMendEmail()).thenReturn("user@example.com");
    when(settings.getMendOrgToken()).thenReturn("");
    when(settings.getMendProjectToken()).thenReturn("project-1");
    when(settings.getCacheDurationMinutes()).thenReturn(60);
    when(settings.isDisableVulnerabilityCache()).thenReturn(false);
  }

  @AfterEach
  void tearDown() {
    executorService.shutdownNow();
    httpRequests.close();
    settingsMock.close();
    credentialsMock.close();
  }

  private void stubLogin(HttpRequests.Request loginRequest) throws IOException {
    RequestBuilder builder = builder(loginRequest);
    httpRequests.when(() -> HttpRequests.post(anyString(), anyString())).thenReturn(builder);
  }

  private void stubAlerts(HttpRequests.Request alertsRequest) throws IOException {
    RequestBuilder builder = builder(alertsRequest);
    httpRequests.when(() -> HttpRequests.request(anyString())).thenReturn(builder);
  }

  @Test
  @DisplayName("should_not_call_mend_when_disabled")
  void shouldNotCallMendWhenDisabled() {
    // Given
    when(settings.isMendEnabled()).thenReturn(false);

    // When
    MendScanOutcome outcome = client.checkDependencies(List.of(pkg)).join();

    // Then
    assertThat(outcome.vulnerabilities()).isEmpty();
    assertThat(outcome.error()).isNull();
    httpRequests.verify(() -> HttpRequests.request(anyString()), never());
    httpRequests.verify(() -> HttpRequests.post(anyString(), anyString()), never());
  }

  @Test
  @DisplayName("should_fail_configuration_without_user_key")
  void shouldFailConfigurationWithoutUserKey() {
    // Given
    credentialsMock.when(MendCredentials::loadUserKey).thenReturn("");

    // When / Then
    assertThatThrownBy(() -> client.checkDependencies(List.of(pkg)).join())
        .isInstanceOf(CompletionException.class)
        .cause()
        .isInstanceOf(MendConfigurationException.class)
        .hasMessageContaining("user key");
  }

  @Test
  @DisplayName("should_login_and_map_project_alerts")
  void shouldLoginAndMapProjectAlerts() throws IOException {
    // Given
    URLConnection loginConnection = mock(URLConnection.class);
    URLConnection alertsConnection = mock(URLConnection.class);
    HttpRequests.Request loginRequest = request(loginConnection, LOGIN_JSON);
    HttpRequests.Request alertsRequest = request(alertsConnection, ALERTS_JSON);
    stubLogin(loginRequest);
    stubAlerts(alertsRequest);

    // When
    MendScanOutcome outcome = client.checkDependencies(List.of(pkg)).join();

    // Then
    PackageKey key = new PackageKey("org.example:lib", "1.0.0", Ecosystem.MAVEN);
    assertThat(outcome.error()).isNull();
    assertThat(outcome.vulnerabilities()).containsOnlyKeys(key);
    OsvVulnerability vuln = outcome.vulnerabilities().get(key).getFirst();
    assertThat(vuln.id()).isEqualTo("CVE-2024-0001");
    assertThat(vuln.references())
        .extracting(OsvVulnerability.Reference::url)
        .contains("https://example.com/advisory", "https://example.com/fix");
    verify(loginConnection, never()).setRequestProperty(eq("Authorization"), anyString());
    verify(alertsConnection).setRequestProperty("Authorization", "Bearer jwt-1");

    ArgumentCaptor<String> body = ArgumentCaptor.forClass(String.class);
    verify(loginRequest).write(body.capture());
    assertThat(body.getValue())
        .contains("\"email\":\"user@example.com\"")
        .contains("\"userKey\":\"user-key\"")
        .doesNotContain("orgToken");
  }

  @Test
  @DisplayName("should_ignore_alerts_for_packages_not_present_locally")
  void shouldIgnoreAlertsForAbsentPackages() throws IOException {
    // Given
    URLConnection connection = mock(URLConnection.class);
    stubLogin(request(connection, LOGIN_JSON));
    stubAlerts(request(connection, ALERTS_JSON));
    OsvPackage other = new OsvPackage("org.example:other", Ecosystem.MAVEN, "1.0.0");

    // When
    MendScanOutcome outcome = client.checkDependencies(List.of(other)).join();

    // Then
    assertThat(outcome.vulnerabilities()).isEmpty();
  }

  @Test
  @DisplayName("should_cache_alerts_until_invalidated_or_cache_disabled")
  void shouldCacheAlerts() throws IOException {
    // Given
    URLConnection connection = mock(URLConnection.class);
    stubLogin(request(connection, LOGIN_JSON));
    stubAlerts(request(connection, ALERTS_JSON));

    // When
    client.checkDependencies(List.of(pkg)).join();
    client.checkDependencies(List.of(pkg)).join();

    // Then
    httpRequests.verify(() -> HttpRequests.request(anyString()), times(1));

    // When: caching disabled
    when(settings.isDisableVulnerabilityCache()).thenReturn(true);
    client.checkDependencies(List.of(pkg)).join();

    // Then
    httpRequests.verify(() -> HttpRequests.request(anyString()), times(2));
    httpRequests.verify(() -> HttpRequests.post(anyString(), anyString()), times(1));
  }

  @Test
  @DisplayName("should_follow_pagination_until_is_last_page")
  void shouldFollowPagination() throws IOException {
    // Given
    URLConnection connection = mock(URLConnection.class);
    HttpRequests.Request loginRequest = request(connection, LOGIN_JSON);
    HttpRequests.Request alertsRequest = mock(HttpRequests.Request.class);
    when(alertsRequest.getConnection()).thenReturn(connection);
    when(alertsRequest.readString()).thenReturn(ALERTS_PAGE_1, ALERTS_PAGE_2);
    stubLogin(loginRequest);
    stubAlerts(alertsRequest);

    // When
    MendScanOutcome outcome = client.checkDependencies(List.of(pkg)).join();

    // Then
    assertThat(outcome.vulnerabilities().values().iterator().next())
        .extracting(OsvVulnerability::id)
        .containsExactly("CVE-2024-0001", "CVE-2024-0002");
    httpRequests.verify(() -> HttpRequests.request(anyString()), times(2));
  }

  @Test
  @DisplayName("should_relogin_once_after_unauthorized")
  void shouldReloginOnceAfterUnauthorized() throws IOException {
    // Given
    URLConnection connection = mock(URLConnection.class);
    HttpRequests.Request loginRequest = request(connection, LOGIN_JSON);
    HttpRequests.Request alertsRequest = mock(HttpRequests.Request.class);
    when(alertsRequest.getConnection()).thenReturn(connection);
    when(alertsRequest.readString())
        .thenThrow(new HttpRequests.HttpStatusException("unauthorized", 401, "url"))
        .thenReturn(ALERTS_JSON);
    stubLogin(loginRequest);
    stubAlerts(alertsRequest);

    // When
    MendScanOutcome outcome = client.checkDependencies(List.of(pkg)).join();

    // Then
    assertThat(outcome.error()).isNull();
    assertThat(outcome.vulnerabilities()).isNotEmpty();
    httpRequests.verify(() -> HttpRequests.post(anyString(), anyString()), times(2));
  }

  @Test
  @DisplayName("should_return_partial_outcome_on_runtime_failure")
  void shouldReturnPartialOutcomeOnRuntimeFailure() throws IOException {
    // Given
    URLConnection connection = mock(URLConnection.class);
    stubLogin(request(connection, LOGIN_JSON));
    HttpRequests.Request alertsRequest = mock(HttpRequests.Request.class);
    when(alertsRequest.getConnection()).thenReturn(connection);
    when(alertsRequest.readString())
        .thenThrow(new HttpRequests.HttpStatusException("bad request", 400, "url"));
    stubAlerts(alertsRequest);

    // When
    MendScanOutcome outcome = client.checkDependencies(List.of(pkg)).join();

    // Then
    assertThat(outcome.vulnerabilities()).isEmpty();
    assertThat(outcome.error()).isNotBlank();
  }

  @Test
  @DisplayName("should_fail_configuration_when_login_is_rejected")
  void shouldFailConfigurationWhenLoginIsRejected() throws IOException {
    // Given
    URLConnection connection = mock(URLConnection.class);
    HttpRequests.Request loginRequest = mock(HttpRequests.Request.class);
    when(loginRequest.getConnection()).thenReturn(connection);
    when(loginRequest.readString())
        .thenThrow(new HttpRequests.HttpStatusException("forbidden", 403, "url"));
    stubLogin(loginRequest);

    // When / Then
    assertThatThrownBy(() -> client.checkDependencies(List.of(pkg)).join())
        .isInstanceOf(CompletionException.class)
        .cause()
        .isInstanceOf(MendConfigurationException.class)
        .hasMessageContaining("authentication failed");
  }

  @Test
  @DisplayName("should_use_cached_jwt_between_alerts_refreshes")
  void shouldReuseCachedJwt() throws IOException {
    // Given
    URLConnection connection = mock(URLConnection.class);
    stubLogin(request(connection, LOGIN_JSON));
    stubAlerts(request(connection, ALERTS_JSON));
    when(settings.isDisableVulnerabilityCache()).thenReturn(true);

    // When
    client.checkDependencies(List.of(pkg)).join();
    client.checkDependencies(List.of(pkg)).join();

    // Then
    httpRequests.verify(() -> HttpRequests.post(anyString(), anyString()), times(1));
    httpRequests.verify(() -> HttpRequests.request(anyString()), times(2));
    verify(connection, times(2)).setRequestProperty("Authorization", "Bearer jwt-1");
  }

  @Test
  @DisplayName("should_relogin_when_the_configured_email_changes")
  void shouldReloginWhenEmailChanges() throws IOException {
    // Given: scanning with caching disabled so every scan re-fetches alerts.
    URLConnection connection = mock(URLConnection.class);
    stubLogin(request(connection, LOGIN_JSON));
    stubAlerts(request(connection, ALERTS_JSON));
    when(settings.isDisableVulnerabilityCache()).thenReturn(true);

    // When: the account changes between scans.
    client.checkDependencies(List.of(pkg)).join();
    when(settings.getMendEmail()).thenReturn("other@example.com");
    client.checkDependencies(List.of(pkg)).join();

    // Then: a new login is issued instead of reusing the previous account's JWT.
    httpRequests.verify(() -> HttpRequests.post(anyString(), anyString()), times(2));
    httpRequests.verify(() -> HttpRequests.request(anyString()), times(2));
  }

  @Test
  @DisplayName("should_not_share_alerts_cache_between_accounts")
  void shouldNotShareAlertsCacheBetweenAccounts() throws IOException {
    // Given: cached alerts for the first account.
    URLConnection connection = mock(URLConnection.class);
    stubLogin(request(connection, LOGIN_JSON));
    stubAlerts(request(connection, ALERTS_JSON));

    // When: another account scans the same project token.
    client.checkDependencies(List.of(pkg)).join();
    when(settings.getMendEmail()).thenReturn("other@example.com");
    client.checkDependencies(List.of(pkg)).join();

    // Then: the second account gets its own fetch and login.
    httpRequests.verify(() -> HttpRequests.post(anyString(), anyString()), times(2));
    httpRequests.verify(() -> HttpRequests.request(anyString()), times(2));
  }

  @Test
  @DisplayName("should_invalidate_alerts_cache")
  void shouldInvalidateAlertsCache() throws IOException {
    // Given
    URLConnection connection = mock(URLConnection.class);
    stubLogin(request(connection, LOGIN_JSON));
    stubAlerts(request(connection, ALERTS_JSON));

    // When
    client.checkDependencies(List.of(pkg)).join();
    client.invalidateCache();
    client.checkDependencies(List.of(pkg)).join();

    // Then
    httpRequests.verify(() -> HttpRequests.request(anyString()), times(2));
  }
}
