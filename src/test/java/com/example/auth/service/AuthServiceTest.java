package com.example.auth.service;

import com.example.auth.config.AuthProperties;
import com.example.auth.domain.Enums;
import com.example.auth.domain.OneTimeToken;
import com.example.auth.domain.RefreshToken;
import com.example.auth.domain.User;
import com.example.auth.dto.Dtos;
import com.example.auth.exception.ApiException;
import com.example.auth.infra.CryptoService;
import com.example.auth.infra.RedisService;
import com.example.auth.repository.OneTimeTokenRepository;
import com.example.auth.repository.RefreshTokenRepository;
import com.example.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserRepository userRepository;
    @Mock
    private OneTimeTokenRepository oneTimeTokenRepository;
    @Mock
    private RefreshTokenRepository refreshTokenRepository;
    @Mock
    private PasswordPolicy passwordPolicy;
    @Mock
    private CryptoService cryptoService;
    @Mock
    private RefreshTokenService refreshTokenService;
    @Mock
    private MfaService mfaService;
    @Mock
    private AuditService auditService;
    @Mock
    private RedisService redisService;
    @Mock
    private AuthProperties authProperties;

    private Clock clock;
    private AuthService authService;

    private final Instant fixedInstant = Instant.parse("2026-01-01T12:00:00Z");

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));
        authService = new AuthService(
                userRepository,
                oneTimeTokenRepository,
                refreshTokenRepository,
                passwordPolicy,
                cryptoService,
                refreshTokenService,
                mfaService,
                auditService,
                redisService,
                authProperties,
                clock
        );
    }

    @Test
    void registerSuccess() {
        Dtos.RegisterRequest request = new Dtos.RegisterRequest("test@example.com", "Password123!", "Test User");
        when(userRepository.existsByEmail("test@example.com")).thenReturn(false);
        when(cryptoService.generateRandomBase64Url(32)).thenReturn("raw-ott-token");
        when(cryptoService.sha256Hex("raw-ott-token")).thenReturn("ott-token-hash");

        authService.register(request, "127.0.0.1", "Mozilla/5.0");

        verify(passwordPolicy).validate("Password123!", "test@example.com");
        verify(userRepository).save(any(User.class));
        verify(oneTimeTokenRepository).save(any(OneTimeToken.class));
        verify(auditService, times(2)).recordEvent(any(), any(), any(), eq("127.0.0.1"), eq("Mozilla/5.0"), any(), any(), any());
    }

    @Test
    void registerExistingEmailRecordsAuditAndReturns() {
        Dtos.RegisterRequest request = new Dtos.RegisterRequest("existing@example.com", "Password123!", "Test User");
        when(userRepository.existsByEmail("existing@example.com")).thenReturn(true);

        authService.register(request, "127.0.0.1", "Mozilla/5.0");

        verify(passwordPolicy, never()).validate(anyString(), anyString());
        verify(userRepository, never()).save(any());
        verify(auditService).recordEvent(
                eq(null),
                eq(Enums.AuditEventType.REGISTRATION_ATTEMPT_EXISTING_EMAIL),
                eq(Enums.AuditOutcome.SUCCESS),
                eq("127.0.0.1"),
                eq("Mozilla/5.0"),
                eq("Attempt to register existing email"),
                eq(Enums.OutboxTopic.AUTH_NOTIFICATIONS),
                any()
        );
    }

    @Test
    void verifyEmailSuccess() {
        Dtos.VerifyEmailRequest request = new Dtos.VerifyEmailRequest("raw-token");
        String tokenHash = "token-hash";
        when(cryptoService.sha256Hex("raw-token")).thenReturn(tokenHash);

        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.PENDING_VERIFICATION, fixedInstant, fixedInstant, fixedInstant);
        OneTimeToken ott = new OneTimeToken(UUID.randomUUID(), user, Enums.OneTimeTokenPurpose.EMAIL_VERIFICATION, tokenHash, fixedInstant.plusSeconds(3600), fixedInstant);

        when(oneTimeTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(ott));

        authService.verifyEmail(request, "127.0.0.1", "Mozilla/5.0");

        assertNotNull(ott.getUsedAt());
        assertEquals(Enums.UserStatus.ACTIVE, user.getStatus());
        verify(oneTimeTokenRepository).save(ott);
        verify(userRepository).save(user);
        verify(auditService).recordEvent(eq(userId), eq(Enums.AuditEventType.EMAIL_VERIFIED), eq(Enums.AuditOutcome.SUCCESS), any(), any(), any(), any(), any());
    }

    @Test
    void verifyEmailInvalidTokenNotFoundThrowsException() {
        Dtos.VerifyEmailRequest request = new Dtos.VerifyEmailRequest("invalid-token");
        when(cryptoService.sha256Hex("invalid-token")).thenReturn("hash");
        when(oneTimeTokenRepository.findByTokenHash("hash")).thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () -> authService.verifyEmail(request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("INVALID_TOKEN", ex.getCode());
    }

    @Test
    void verifyEmailUsedTokenThrowsException() {
        Dtos.VerifyEmailRequest request = new Dtos.VerifyEmailRequest("used-token");
        String tokenHash = "hash";
        when(cryptoService.sha256Hex("used-token")).thenReturn(tokenHash);

        User user = new User(UUID.randomUUID(), "test@example.com", "hash", "Name", Enums.UserStatus.PENDING_VERIFICATION, fixedInstant, fixedInstant, fixedInstant);
        OneTimeToken ott = new OneTimeToken(UUID.randomUUID(), user, Enums.OneTimeTokenPurpose.EMAIL_VERIFICATION, tokenHash, fixedInstant.plusSeconds(3600), fixedInstant);
        ott.setUsedAt(fixedInstant.minusSeconds(10));

        when(oneTimeTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(ott));

        ApiException ex = assertThrows(ApiException.class, () -> authService.verifyEmail(request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("INVALID_TOKEN", ex.getCode());
    }

    @Test
    void verifyEmailExpiredTokenThrowsException() {
        Dtos.VerifyEmailRequest request = new Dtos.VerifyEmailRequest("expired-token");
        String tokenHash = "hash";
        when(cryptoService.sha256Hex("expired-token")).thenReturn(tokenHash);

        User user = new User(UUID.randomUUID(), "test@example.com", "hash", "Name", Enums.UserStatus.PENDING_VERIFICATION, fixedInstant, fixedInstant, fixedInstant);
        OneTimeToken ott = new OneTimeToken(UUID.randomUUID(), user, Enums.OneTimeTokenPurpose.EMAIL_VERIFICATION, tokenHash, fixedInstant.minusSeconds(10), fixedInstant);

        when(oneTimeTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(ott));

        ApiException ex = assertThrows(ApiException.class, () -> authService.verifyEmail(request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("INVALID_TOKEN", ex.getCode());
    }

    @Test
    void verifyEmailWrongPurposeThrowsException() {
        Dtos.VerifyEmailRequest request = new Dtos.VerifyEmailRequest("wrong-purpose-token");
        String tokenHash = "hash";
        when(cryptoService.sha256Hex("wrong-purpose-token")).thenReturn(tokenHash);

        User user = new User(UUID.randomUUID(), "test@example.com", "hash", "Name", Enums.UserStatus.PENDING_VERIFICATION, fixedInstant, fixedInstant, fixedInstant);
        OneTimeToken ott = new OneTimeToken(UUID.randomUUID(), user, Enums.OneTimeTokenPurpose.PASSWORD_RESET, tokenHash, fixedInstant.plusSeconds(3600), fixedInstant);

        when(oneTimeTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(ott));

        ApiException ex = assertThrows(ApiException.class, () -> authService.verifyEmail(request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("INVALID_TOKEN", ex.getCode());
    }

    @Test
    void loginSuccessWithoutMfa() {
        UUID userId = UUID.randomUUID();
        org.springframework.security.crypto.argon2.Argon2PasswordEncoder encoder = new org.springframework.security.crypto.argon2.Argon2PasswordEncoder(16, 32, 1, 19456, 2);
        String passwordHash = encoder.encode("Password123!");

        User user = new User(userId, "test@example.com", passwordHash, "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(false);

        Dtos.LoginRequest request = new Dtos.LoginRequest("test@example.com", "Password123!", "Chrome");
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(user));

        RefreshTokenService.CreatedRefreshTokenResult tokenResult = new RefreshTokenService.CreatedRefreshTokenResult("raw", UUID.randomUUID(), fixedInstant);
        when(refreshTokenService.createRefreshToken(user, "Chrome", "127.0.0.1", "Agent")).thenReturn(tokenResult);

        AuthService.LoginResult result = authService.login(request, "127.0.0.1", "Agent");

        assertNotNull(result);
        assertFalse(result.mfaRequired());
        assertNull(result.mfaToken());
        assertEquals(tokenResult, result.tokenResult());
        verify(auditService).recordEvent(eq(userId), eq(Enums.AuditEventType.LOGIN_SUCCEEDED), eq(Enums.AuditOutcome.SUCCESS), any(), any(), any(), any(), any());
    }

    @Test
    void loginSuccessWithMfa() {
        UUID userId = UUID.randomUUID();
        org.springframework.security.crypto.argon2.Argon2PasswordEncoder encoder = new org.springframework.security.crypto.argon2.Argon2PasswordEncoder(16, 32, 1, 19456, 2);
        String passwordHash = encoder.encode("Password123!");

        User user = new User(userId, "test@example.com", passwordHash, "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(true);

        Dtos.LoginRequest request = new Dtos.LoginRequest("test@example.com", "Password123!", "Chrome");
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(user));
        when(mfaService.createMfaChallenge(userId)).thenReturn("mfa-token-123");

        AuthService.LoginResult result = authService.login(request, "127.0.0.1", "Agent");

        assertNotNull(result);
        assertTrue(result.mfaRequired());
        assertEquals("mfa-token-123", result.mfaToken());
        assertNull(result.tokenResult());
        verify(auditService).recordEvent(eq(userId), eq(Enums.AuditEventType.MFA_CHALLENGE_ISSUED), eq(Enums.AuditOutcome.SUCCESS), any(), any(), any(), any(), any());
    }

    @Test
    void loginUnknownEmailThrowsException() {
        Dtos.LoginRequest request = new Dtos.LoginRequest("unknown@example.com", "Password123!", "Chrome");
        when(userRepository.findByEmail("unknown@example.com")).thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () -> authService.login(request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
        assertEquals("INVALID_CREDENTIALS", ex.getCode());
        verify(auditService).recordEvent(eq(null), eq(Enums.AuditEventType.LOGIN_FAILED), eq(Enums.AuditOutcome.FAILURE), any(), any(), any(), any(), any());
    }

    @Test
    void loginAccountLockedUntilFutureThrowsException() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setLockedUntil(fixedInstant.plusSeconds(3600));

        Dtos.LoginRequest request = new Dtos.LoginRequest("test@example.com", "Password123!", "Chrome");
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(user));

        ApiException ex = assertThrows(ApiException.class, () -> authService.login(request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
        assertEquals("INVALID_CREDENTIALS", ex.getCode());
    }

    @Test
    void loginLockedByAdminThrowsException() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.LOCKED_BY_ADMIN, fixedInstant, fixedInstant, fixedInstant);

        Dtos.LoginRequest request = new Dtos.LoginRequest("test@example.com", "Password123!", "Chrome");
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(user));

        ApiException ex = assertThrows(ApiException.class, () -> authService.login(request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
        assertEquals("INVALID_CREDENTIALS", ex.getCode());
    }

    @Test
    void loginIncorrectPasswordTriggersFailedAttemptAndLockout() {
        UUID userId = UUID.randomUUID();
        org.springframework.security.crypto.argon2.Argon2PasswordEncoder encoder = new org.springframework.security.crypto.argon2.Argon2PasswordEncoder(16, 32, 1, 19456, 2);
        String passwordHash = encoder.encode("Password123!");

        User user = new User(userId, "test@example.com", passwordHash, "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setFailedAttempts(4); // 4 + 1 = 5 attempts -> triggers lock

        Dtos.LoginRequest request = new Dtos.LoginRequest("test@example.com", "WrongPassword!", "Chrome");
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(user));

        ApiException ex = assertThrows(ApiException.class, () -> authService.login(request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
        assertEquals("INVALID_CREDENTIALS", ex.getCode());

        assertEquals(0, user.getFailedAttempts());
        assertNotNull(user.getLockedUntil());
        verify(auditService).recordEvent(eq(userId), eq(Enums.AuditEventType.ACCOUNT_LOCKED), eq(Enums.AuditOutcome.SUCCESS), any(), any(), any(), any(), any());
    }

    @Test
    void loginPendingVerificationThrowsException() {
        UUID userId = UUID.randomUUID();
        org.springframework.security.crypto.argon2.Argon2PasswordEncoder encoder = new org.springframework.security.crypto.argon2.Argon2PasswordEncoder(16, 32, 1, 19456, 2);
        String passwordHash = encoder.encode("Password123!");

        User user = new User(userId, "test@example.com", passwordHash, "Name", Enums.UserStatus.PENDING_VERIFICATION, fixedInstant, fixedInstant, fixedInstant);

        Dtos.LoginRequest request = new Dtos.LoginRequest("test@example.com", "Password123!", "Chrome");
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(user));

        ApiException ex = assertThrows(ApiException.class, () -> authService.login(request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.FORBIDDEN, ex.getStatus());
        assertEquals("EMAIL_NOT_VERIFIED", ex.getCode());
    }

    @Test
    void forgotPasswordUserExistsCreatesToken() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        Dtos.ForgotPasswordRequest request = new Dtos.ForgotPasswordRequest("test@example.com");
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(user));
        when(oneTimeTokenRepository.findByUserIdAndPurposeAndUsedAtIsNull(userId, Enums.OneTimeTokenPurpose.PASSWORD_RESET))
                .thenReturn(Collections.emptyList());
        when(cryptoService.generateRandomBase64Url(32)).thenReturn("raw-reset-token");
        when(cryptoService.sha256Hex("raw-reset-token")).thenReturn("reset-hash");

        authService.forgotPassword(request, "127.0.0.1", "Agent");

        verify(oneTimeTokenRepository).save(any(OneTimeToken.class));
        verify(auditService).recordEvent(eq(userId), eq(Enums.AuditEventType.PASSWORD_RESET_REQUESTED), eq(Enums.AuditOutcome.SUCCESS), any(), any(), any(), any(), any());
    }

    @Test
    void forgotPasswordUserDoesNotExistDoesNothing() {
        Dtos.ForgotPasswordRequest request = new Dtos.ForgotPasswordRequest("missing@example.com");
        when(userRepository.findByEmail("missing@example.com")).thenReturn(Optional.empty());

        assertDoesNotThrow(() -> authService.forgotPassword(request, "127.0.0.1", "Agent"));
        verify(oneTimeTokenRepository, never()).save(any());
    }

    @Test
    void resetPasswordSuccess() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        String rawToken = "reset-raw-token";
        String tokenHash = "reset-token-hash";
        Dtos.ResetPasswordRequest request = new Dtos.ResetPasswordRequest(rawToken, "NewPassword123!");

        OneTimeToken ott = new OneTimeToken(UUID.randomUUID(), user, Enums.OneTimeTokenPurpose.PASSWORD_RESET, tokenHash, fixedInstant.plusSeconds(3600), fixedInstant);

        when(cryptoService.sha256Hex(rawToken)).thenReturn(tokenHash);
        when(oneTimeTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(ott));
        when(refreshTokenRepository.findByUserIdAndRevokedAtIsNull(userId)).thenReturn(Collections.emptyList());

        authService.resetPassword(request, "127.0.0.1", "Agent");

        assertNotNull(ott.getUsedAt());
        verify(passwordPolicy).validate("NewPassword123!", "test@example.com");
        verify(userRepository).save(user);
        verify(redisService).set(eq("uvt:" + userId), anyString(), any(Duration.class));
        verify(auditService).recordEvent(eq(userId), eq(Enums.AuditEventType.PASSWORD_RESET_COMPLETED), eq(Enums.AuditOutcome.SUCCESS), any(), any(), any(), any(), any());
    }

    @Test
    void resetPasswordInvalidTokenThrowsException() {
        Dtos.ResetPasswordRequest request = new Dtos.ResetPasswordRequest("token", "NewPassword123!");
        when(cryptoService.sha256Hex("token")).thenReturn("hash");
        when(oneTimeTokenRepository.findByTokenHash("hash")).thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () -> authService.resetPassword(request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("INVALID_TOKEN", ex.getCode());
    }

    @Test
    void changePasswordSuccess() {
        UUID userId = UUID.randomUUID();
        org.springframework.security.crypto.argon2.Argon2PasswordEncoder encoder = new org.springframework.security.crypto.argon2.Argon2PasswordEncoder(16, 32, 1, 19456, 2);
        String oldPasswordHash = encoder.encode("OldPassword123!");

        User user = new User(userId, "test@example.com", oldPasswordHash, "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        Dtos.PasswordChangeRequest request = new Dtos.PasswordChangeRequest("OldPassword123!", "NewPassword123!");
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        authService.changePassword(userId, request, "127.0.0.1", "Agent");

        verify(passwordPolicy).validate("NewPassword123!", "test@example.com");
        verify(userRepository).save(user);
        verify(redisService).set(eq("uvt:" + userId), anyString(), any(Duration.class));
        verify(auditService).recordEvent(eq(userId), eq(Enums.AuditEventType.PASSWORD_CHANGED), eq(Enums.AuditOutcome.SUCCESS), any(), any(), any(), any(), any());
    }

    @Test
    void changePasswordUserNotFoundThrowsException() {
        UUID userId = UUID.randomUUID();
        Dtos.PasswordChangeRequest request = new Dtos.PasswordChangeRequest("OldPassword123!", "NewPassword123!");
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () -> authService.changePassword(userId, request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
        assertEquals("UNAUTHORIZED", ex.getCode());
    }

    @Test
    void changePasswordInvalidCurrentPasswordThrowsException() {
        UUID userId = UUID.randomUUID();
        org.springframework.security.crypto.argon2.Argon2PasswordEncoder encoder = new org.springframework.security.crypto.argon2.Argon2PasswordEncoder(16, 32, 1, 19456, 2);
        String oldPasswordHash = encoder.encode("OldPassword123!");

        User user = new User(userId, "test@example.com", oldPasswordHash, "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        Dtos.PasswordChangeRequest request = new Dtos.PasswordChangeRequest("WrongPassword!", "NewPassword123!");
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        ApiException ex = assertThrows(ApiException.class, () -> authService.changePassword(userId, request, "127.0.0.1", "Agent"));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
        assertEquals("INVALID_CREDENTIALS", ex.getCode());
    }

    @Test
    void logoutWithRefreshTokenAndAccessTokenJtiSuccess() {
        UUID userId = UUID.randomUUID();
        authService.logout("raw-refresh-token", "jti-123", userId, "127.0.0.1", "Agent");

        verify(refreshTokenService).revokeTokenByRawHash("raw-refresh-token");
        verify(redisService).set(eq("revoked:jti:jti-123"), eq("revoked"), eq(Duration.ofMinutes(15)));
        verify(auditService).recordEvent(eq(userId), eq(Enums.AuditEventType.LOGOUT), eq(Enums.AuditOutcome.SUCCESS), any(), any(), any(), any(), any());
    }

    @Test
    void logoutBlankTokensSkipsRedisAndRefreshTokenRevocation() {
        UUID userId = UUID.randomUUID();
        authService.logout(null, "   ", userId, "127.0.0.1", "Agent");

        verify(refreshTokenService, never()).revokeTokenByRawHash(anyString());
        verify(redisService, never()).set(anyString(), anyString(), any());
        verify(auditService).recordEvent(eq(userId), eq(Enums.AuditEventType.LOGOUT), eq(Enums.AuditOutcome.SUCCESS), any(), any(), any(), any(), any());
    }

    @Test
    void logoutAllSuccess() {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        RefreshToken token = new RefreshToken(UUID.randomUUID(), user, familyId, "hash", "Dev", "127.0.0.1", "Agent", fixedInstant, fixedInstant, fixedInstant);

        when(refreshTokenRepository.findByUserIdAndRevokedAtIsNull(userId)).thenReturn(List.of(token));

        authService.logoutAll(userId, "127.0.0.1", "Agent");

        verify(refreshTokenService).revokeFamily(familyId);
        verify(redisService).set(eq("uvt:" + userId), anyString(), any(Duration.class));
        verify(auditService).recordEvent(eq(userId), eq(Enums.AuditEventType.LOGOUT_ALL), eq(Enums.AuditOutcome.SUCCESS), any(), any(), any(), any(), any());
    }
}
