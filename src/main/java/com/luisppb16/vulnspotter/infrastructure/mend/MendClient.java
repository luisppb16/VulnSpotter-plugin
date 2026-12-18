/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.infrastructure.mend;

import com.intellij.openapi.diagnostic.Logger;
import com.intellij.util.io.HttpRequests;
import com.luisppb16.vulnspotter.domain.model.OsvPackage;
import com.luisppb16.vulnspotter.domain.model.OsvVulnerability;
import com.luisppb16.vulnspotter.domain.model.PackageKey;
import com.luisppb16.vulnspotter.settings.VulnSpotterSettings;
import com.luisppb16.vulnspotter.util.Json;
import java.io.IOException;
import java.io.Serial;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

public class MendClient {

  private static final Logger LOG = Logger.getInstance(MendClient.class);

  private final ExecutorService executorService;
  private final ConcurrentHashMap<String, CacheEntry<List<MendModels.Alert>>> alertsCache =
      new ConcurrentHashMap<>();

  private volatile CachedJwt cachedJwt;

  public MendClient() {
    this(Executors.newFixedThreadPool(4, daemonThreadFactory("VulnSpotter-Mend")));
  }

  public MendClient(ExecutorService executorService) {
    this.executorService = executorService;
  }

  private static ThreadFactory daemonThreadFactory(String prefix) {
    AtomicInteger nextId = new AtomicInteger();
    return runnable -> {
      Thread thread = new Thread(runnable, prefix + "-" + nextId.incrementAndGet());
      thread.setDaemon(true);
      return thread;
    };
  }

  private static boolean isTransient(IOException e) {
    if (e instanceof HttpRequests.HttpStatusException status) {
      int code = status.getStatusCode();
      return code == 429 || code >= 500;
    }
    return true;
  }

  private static void sleepBackoff(int attempt) {
    try {
      Thread.sleep(MendConstants.RETRY_BACKOFF_MS * attempt);
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
    }
  }

  private static String withRetry(HttpCall call) throws IOException {
    IOException lastFailure = null;
    for (int attempt = 1; attempt <= MendConstants.MAX_ATTEMPTS; attempt++) {
      try {
        return call.read();
      } catch (IOException e) {
        if (!isTransient(e)) {
          throw e;
        }
        lastFailure = e;
        if (attempt < MendConstants.MAX_ATTEMPTS) {
          sleepBackoff(attempt);
        }
      }
    }
    throw lastFailure;
  }

  private static MendConfig readConfig() {
    VulnSpotterSettings settings = VulnSpotterSettings.getInstance();
    String baseUrl = VulnSpotterSettings.normalizeMendBaseUrl(settings.getMendBaseUrl());
    String email = trimToEmpty(settings.getMendEmail());
    String orgToken = trimToEmpty(settings.getMendOrgToken());
    String projectToken = trimToEmpty(settings.getMendProjectToken());

    List<String> missing = new ArrayList<>();
    if (email.isEmpty()) {
      missing.add("email");
    }
    if (projectToken.isEmpty()) {
      missing.add("project token");
    }
    if (!missing.isEmpty()) {
      throw new MendConfigurationException(
          "Mend.io is enabled but not configured: missing " + String.join(", ", missing));
    }

    String userKey = trimToEmpty(MendCredentials.loadUserKey());
    if (userKey.isEmpty()) {
      throw new MendConfigurationException(
          "Mend.io is enabled but no user key is stored. Enter it in Settings | Tools |"
              + " VulnSpotter.");
    }

    return new MendConfig(
        baseUrl, email, orgToken, projectToken, userKey, settings.getCacheDurationMinutes());
  }

  private static String trimToEmpty(String value) {
    return value == null ? "" : value.trim();
  }

  private static String emptyToNull(String value) {
    return value == null || value.isBlank() ? null : value;
  }

  private static String alertsUrl(MendConfig config, int page) {
    return config.baseUrl()
        + MendConstants.ALERTS_PATH.formatted(
            URLEncoder.encode(config.projectToken(), StandardCharsets.UTF_8))
        + "?pageSize="
        + MendConstants.PAGE_SIZE
        + "&page="
        + page
        + "&optionalColumns="
        + MendConstants.ALERTS_OPTIONAL_COLUMNS;
  }

  private static boolean isLastPage(MendModels.AdditionalData additionalData) {
    return additionalData == null || "true".equalsIgnoreCase(additionalData.isLastPage());
  }

  public static String failureMessage(Throwable error) {
    Throwable cause = error;
    while (cause instanceof java.util.concurrent.CompletionException && cause.getCause() != null) {
      cause = cause.getCause();
    }
    if (cause instanceof HttpRequests.HttpStatusException status) {
      return switch (status.getStatusCode()) {
        case 401 ->
            "Mend.io rejected the credentials (HTTP 401); check email, user key and organization"
                + " token.";
        case 403 ->
            "Mend.io denied access to the project (HTTP 403); check the organization and project"
                + " tokens.";
        case 404 -> "Mend.io could not find the project (HTTP 404); check the project token.";
        case 429 -> "Mend.io rate limit reached (HTTP 429); try again later.";
        default -> "Mend.io returned HTTP " + status.getStatusCode() + ".";
      };
    }
    String message = cause.getMessage();
    return message == null || message.isBlank() ? cause.getClass().getSimpleName() : message;
  }

  private static boolean sameCredentials(MendConfig first, MendConfig second) {
    return first.baseUrl().equals(second.baseUrl())
        && first.email().equals(second.email())
        && Objects.equals(first.orgToken(), second.orgToken())
        && first.userKey().equals(second.userKey());
  }

  public boolean isEnabled() {
    return VulnSpotterSettings.getInstance().isMendEnabled();
  }

  public CompletableFuture<MendScanOutcome> checkDependencies(List<OsvPackage> packages) {
    if (!isEnabled()) {
      return CompletableFuture.completedFuture(new MendScanOutcome(Map.of(), null));
    }
    List<OsvPackage> dependencies = packages == null ? List.of() : packages;
    try {
      return CompletableFuture.supplyAsync(
          () -> doCheckDependencies(dependencies), executorService);
    } catch (RejectedExecutionException e) {
      return CompletableFuture.failedFuture(
          new CancellationException("Scan pipeline already shut down"));
    }
  }

  public void invalidateCache() {
    alertsCache.clear();
  }

  public void shutdown() {
    executorService.shutdown();
  }

  private MendScanOutcome doCheckDependencies(List<OsvPackage> packages) {
    try {
      VulnSpotterSettings settings = VulnSpotterSettings.getInstance();
      String baseUrl = VulnSpotterSettings.normalizeMendBaseUrl(settings.getMendBaseUrl());
      String projectToken = trimToEmpty(settings.getMendProjectToken());
      boolean cacheDisabled = settings.isDisableVulnerabilityCache();
      String cacheKey =
          baseUrl
              + "|"
              + trimToEmpty(settings.getMendEmail())
              + "|"
              + trimToEmpty(settings.getMendOrgToken())
              + "|"
              + projectToken;

      if (!cacheDisabled && !projectToken.isEmpty()) {
        CacheEntry<List<MendModels.Alert>> entry = alertsCache.get(cacheKey);
        if (entry != null && entry.isFresh()) {
          return new MendScanOutcome(MendMapper.toVulnerabilityMap(entry.value(), packages), null);
        }
      }

      MendConfig config = readConfig();
      FetchedAlerts fetched = fetchAlerts(config);
      if (!cacheDisabled && fetched.warning() == null) {
        Instant expiration = Instant.now().plus(Duration.ofMinutes(config.cacheMinutes()));
        alertsCache.put(cacheKey, new CacheEntry<>(fetched.alerts(), expiration));
      }
      Map<PackageKey, List<OsvVulnerability>> vulnerabilities =
          MendMapper.toVulnerabilityMap(fetched.alerts(), packages);
      return new MendScanOutcome(vulnerabilities, fetched.warning());
    } catch (MendConfigurationException e) {
      throw e;
    } catch (IOException | RuntimeException e) {
      String message = failureMessage(e);
      LOG.warn("Mend.io lookup failed: " + message);
      return new MendScanOutcome(Map.of(), message);
    }
  }

  private FetchedAlerts fetchAlerts(MendConfig config) throws IOException {
    String jwt = currentJwt(config);
    List<MendModels.Alert> alerts = new ArrayList<>();
    boolean relogged = false;

    for (int page = 0; page < MendConstants.MAX_PAGES; page++) {
      String url = alertsUrl(config, page);
      MendModels.AlertsResponse response;
      try {
        response = getAlerts(url, jwt);
      } catch (HttpRequests.HttpStatusException e) {
        if (e.getStatusCode() == 401 && !relogged) {
          relogged = true;
          jwt = login(config);
          response = getAlerts(url, jwt);
        } else {
          throw e;
        }
      }

      List<MendModels.Alert> pageAlerts = response.retVal();
      if (pageAlerts == null || pageAlerts.isEmpty()) {
        return new FetchedAlerts(List.copyOf(alerts), null);
      }
      alerts.addAll(pageAlerts);
      if (isLastPage(response.additionalData())) {
        return new FetchedAlerts(List.copyOf(alerts), null);
      }
    }

    return new FetchedAlerts(
        List.copyOf(alerts),
        "Mend.io returned more alerts than the paging cap allows; results may be incomplete.");
  }

  private String currentJwt(MendConfig config) throws IOException {
    CachedJwt cached = cachedJwt;
    if (cached != null
        && Instant.now().isBefore(cached.expiration())
        && sameCredentials(cached.config(), config)) {
      return cached.jwt();
    }
    return login(config);
  }

  private String login(MendConfig config) throws IOException {
    MendModels.LoginRequest request =
        new MendModels.LoginRequest(
            config.email(), emptyToNull(config.orgToken()), config.userKey());
    String body = Json.MAPPER.writeValueAsString(request);

    String response;
    try {
      response = postJson(config.baseUrl() + MendConstants.LOGIN_PATH, body, null);
    } catch (HttpRequests.HttpStatusException e) {
      if (e.getStatusCode() == 401 || e.getStatusCode() == 403) {
        throw new MendConfigurationException(
            "Mend.io authentication failed; check email, user key and organization token.", e);
      }
      throw e;
    }

    MendModels.LoginResponse login =
        Json.MAPPER.readValue(response, MendModels.LoginResponse.class);
    if (login.retVal() == null
        || login.retVal().jwtToken() == null
        || login.retVal().jwtToken().isBlank()) {
      throw new MendConfigurationException("Mend.io login returned no access token.");
    }

    String jwt = login.retVal().jwtToken();
    cachedJwt = new CachedJwt(config, jwt, Instant.now().plusMillis(MendConstants.JWT_TTL_MILLIS));
    return jwt;
  }

  private MendModels.AlertsResponse getAlerts(String url, String jwt) throws IOException {
    String body = getJson(url, jwt);
    return Json.MAPPER.readValue(body, MendModels.AlertsResponse.class);
  }

  private String getJson(String url, String bearer) throws IOException {
    return withRetry(() ->
        HttpRequests.request(url)
            .connectTimeout(MendConstants.HTTP_TIMEOUT_MS)
            .readTimeout(MendConstants.HTTP_TIMEOUT_MS)
            .connect(request -> {
              request.getConnection().setRequestProperty("Authorization", "Bearer " + bearer);
              return request.readString();
            }));
  }

  private String postJson(String url, String body, String bearer) throws IOException {
    return withRetry(() ->
        HttpRequests.post(url, "application/json")
            .connectTimeout(MendConstants.HTTP_TIMEOUT_MS)
            .readTimeout(MendConstants.HTTP_TIMEOUT_MS)
            .connect(request -> {
              if (bearer != null) {
                request.getConnection().setRequestProperty("Authorization", "Bearer " + bearer);
              }
              request.write(body);
              return request.readString();
            }));
  }

  @FunctionalInterface
  private interface HttpCall {
    String read() throws IOException;
  }

  private record MendConfig(
      String baseUrl,
      String email,
      String orgToken,
      String projectToken,
      String userKey,
      int cacheMinutes) {}

  private record FetchedAlerts(List<MendModels.Alert> alerts, String warning) {}

  private record CachedJwt(MendConfig config, String jwt, Instant expiration) {}

  private record CacheEntry<T>(T value, Instant expiration) {

    boolean isFresh() {
      return Instant.now().isBefore(expiration);
    }
  }

  public record MendScanOutcome(
      Map<PackageKey, List<OsvVulnerability>> vulnerabilities, String error) {

    public MendScanOutcome {
      vulnerabilities = vulnerabilities == null ? Map.of() : Map.copyOf(vulnerabilities);
    }
  }

  public static final class MendConfigurationException extends RuntimeException {

    @Serial private static final long serialVersionUID = 1L;

    public MendConfigurationException(String message) {
      super(message);
    }

    public MendConfigurationException(String message, Throwable cause) {
      super(message, cause);
    }
  }
}
