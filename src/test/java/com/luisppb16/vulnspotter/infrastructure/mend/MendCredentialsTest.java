/*
 * *****************************************************************************
 * Copyright (c)  2026 Luis Paolo Pepe Barra (@LuisPPB16).
 * All rights reserved.
 * *****************************************************************************
 */

package com.luisppb16.vulnspotter.infrastructure.mend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.intellij.credentialStore.CredentialAttributes;
import com.intellij.credentialStore.Credentials;
import com.intellij.ide.passwordSafe.PasswordSafe;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

@DisplayName("MendCredentials Test Suite")
class MendCredentialsTest {

  private PasswordSafe passwordSafe;
  private MockedStatic<PasswordSafe> passwordSafeMock;

  @BeforeEach
  void setUp() {
    MendCredentials.resetCache();
    passwordSafe = mock(PasswordSafe.class);
    passwordSafeMock = mockStatic(PasswordSafe.class);
    passwordSafeMock.when(PasswordSafe::getInstance).thenReturn(passwordSafe);
  }

  @AfterEach
  void tearDown() {
    MendCredentials.resetCache();
    passwordSafeMock.close();
  }

  @Test
  @DisplayName("should_read_the_stored_user_key_once")
  void shouldReadStoredUserKeyOnce() {
    // Given
    when(passwordSafe.get(any(CredentialAttributes.class)))
        .thenReturn(new Credentials(null, "stored-key"));

    // When
    String first = MendCredentials.loadUserKey();
    String second = MendCredentials.loadUserKey();

    // Then
    assertThat(first).isEqualTo("stored-key");
    assertThat(second).isEqualTo("stored-key");
    verify(passwordSafe, times(1)).get(any(CredentialAttributes.class));
  }

  @Test
  @DisplayName("should_serve_the_cached_key_without_touching_the_password_safe")
  void shouldServeCachedKey() {
    // Given
    MendCredentials.cacheUserKey("cached-key");

    // When
    String loaded = MendCredentials.loadUserKey();

    // Then
    assertThat(loaded).isEqualTo("cached-key");
    verify(passwordSafe, never()).get(any(CredentialAttributes.class));
  }

  @Test
  @DisplayName("should_persist_and_clear_the_stored_user_key")
  void shouldPersistAndClearStoredUserKey() {
    // Given
    ArgumentCaptor<Credentials> saved = ArgumentCaptor.forClass(Credentials.class);

    // When
    MendCredentials.persistUserKey("new-key");

    // Then
    verify(passwordSafe).set(any(CredentialAttributes.class), saved.capture());
    assertThat(saved.getValue().getPasswordAsString()).isEqualTo("new-key");
    assertThat(MendCredentials.loadUserKey()).isEqualTo("new-key");

    // When
    MendCredentials.persistUserKey("");

    // Then
    ArgumentCaptor<Credentials> cleared = ArgumentCaptor.forClass(Credentials.class);
    verify(passwordSafe, times(2)).set(any(CredentialAttributes.class), cleared.capture());
    assertThat(cleared.getValue()).isNull();
    assertThat(MendCredentials.loadUserKey()).isEmpty();
  }

  @Test
  @DisplayName("should_degrade_when_the_password_safe_is_unavailable")
  void shouldDegradeWhenPasswordSafeIsUnavailable() {
    // Given
    when(passwordSafe.get(any(CredentialAttributes.class)))
        .thenThrow(new IllegalStateException("locked"));

    // When
    String loaded = MendCredentials.loadUserKey();

    // Then
    assertThat(loaded).isNull();
  }
}
