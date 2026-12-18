/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.infrastructure.mend;

import com.intellij.credentialStore.CredentialAttributes;
import com.intellij.credentialStore.Credentials;
import com.intellij.ide.passwordSafe.PasswordSafe;
import com.intellij.openapi.diagnostic.Logger;
import org.jetbrains.annotations.VisibleForTesting;

public final class MendCredentials {

  private static final Logger LOG = Logger.getInstance(MendCredentials.class);
  private static final String SERVICE_NAME = "IntelliJ Platform VulnSpotter — Mend";

  private static volatile String cachedUserKey;

  private MendCredentials() {}

  public static String loadUserKey() {
    String cached = cachedUserKey;
    if (cached != null) {
      return cached;
    }
    try {
      Credentials credentials = PasswordSafe.getInstance().get(attributes());
      String userKey = credentials == null ? null : credentials.getPasswordAsString();
      cachedUserKey = userKey;
      return userKey;
    } catch (RuntimeException e) {
      LOG.warn("Could not read the Mend user key from the password safe", e);
      return null;
    }
  }

  public static void cacheUserKey(String userKey) {
    cachedUserKey = userKey == null ? "" : userKey;
  }

  public static void persistUserKey(String userKey) {
    String normalized = userKey == null || userKey.isBlank() ? null : userKey;
    try {
      PasswordSafe.getInstance()
          .set(attributes(), normalized == null ? null : new Credentials(null, normalized));
      cachedUserKey = normalized == null ? "" : normalized;
    } catch (RuntimeException e) {
      LOG.warn("Could not store the Mend user key in the password safe", e);
    }
  }

  @VisibleForTesting
  static void resetCache() {
    cachedUserKey = null;
  }

  private static CredentialAttributes attributes() {
    return new CredentialAttributes(SERVICE_NAME);
  }
}
