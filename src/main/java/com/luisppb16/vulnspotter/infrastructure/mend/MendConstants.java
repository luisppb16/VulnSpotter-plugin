/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.infrastructure.mend;

public final class MendConstants {

  public static final String SOURCE_MEND = "MEND";
  public static final String LOGIN_PATH = "/api/v2.0/login";
  public static final String ALERTS_PATH = "/api/v2.0/projects/%s/alerts/security";
  public static final String ALERTS_OPTIONAL_COLUMNS = "minimalFixVersionFromExtraData";
  public static final int PAGE_SIZE = 200;
  public static final int MAX_PAGES = 50;
  public static final int HTTP_TIMEOUT_MS = 10000;
  public static final int MAX_ATTEMPTS = 3;
  public static final long RETRY_BACKOFF_MS = 500;
  public static final long JWT_TTL_MILLIS = 9 * 60 * 1000L;

  private MendConstants() {
    throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
  }
}
