package com.example.auth.service;

import com.example.auth.domain.Enums;
import com.example.auth.domain.MfaRecoveryCode;
import com.example.auth.domain.User;
import com.example.auth.infra.CryptoService;
import com.example.auth.infra.RedisService;
import com.example.auth.repository.MfaRecoveryCodeRepository;
import com.example.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class MfaServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private MfaRecoveryCodeRepository mfaRecoveryCodeRepository;

    @Mock
    private TotpService totpService;

    @Mock
    private CryptoService cryptoService;

    @Mock
    private RedisService redisService;

    private MfaService mfaService;

    @BeforeEach
    void setUp() {
        mfaService = new MfaService(
                userRepository,
                mfaRecoveryCodeRepository,
                totpService,
                cryptoService,
                redisService
        );
    }

    @Test
    void enrollSuccess() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(false);

        when(totpService.generateNewSecret()).thenReturn("JBSWY3DPEHPK3PXP");
        when(cryptoService.encrypt("JBSWY3DPEHPK3PXP")).thenReturn("encrypted-secret");
        when(totpService.getOtpauthUri("test@example.com", "JBSWY3DPEHPK3PXP"))
                .thenReturn("otpauth://totp/AuthService:test@example.com?secret=JBSWY3DPEHPK3PXP");

        MfaService.EnrollResult result = mfaService.enroll(user);

        assertNotNull(result);
        assertEquals("JBSWY3DPEHPK3PXP", result.secret());
        assertEquals("otpauth://totp/AuthService:test@example.com?secret=JBSWY3DPEHPK3PXP", result.otpauthUri());
        assertFalse(user.isMfaEnabled());
        assertEquals("encrypted-secret", user.getMfaSecretEnc());
        verify(userRepository).save(user);
    }

    @Test
    void enrollAlreadyEnabledThrowsException() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(true);

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, () -> mfaService.enroll(user));
        assertEquals("MFA is already enabled", ex.getMessage());
        assertEquals("MFA_ALREADY_ENABLED", ex.getCode());
        verify(userRepository, never()).save(any());
    }

    @Test
    void confirmEnrollmentSuccess() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(false);
        user.setMfaSecretEnc("encrypted-secret");

        when(totpService.getMatchingStep("encrypted-secret", "123456")).thenReturn(123456L);
        when(totpService.generateRecoveryCodes()).thenReturn(List.of("code1", "code2"));
        when(cryptoService.sha256Hex(anyString())).thenReturn("hash-recovery-code");

        List<String> recoveryCodes = mfaService.confirmEnrollment(user, "123456");

        assertNotNull(recoveryCodes);
        assertEquals(2, recoveryCodes.size());
        assertTrue(user.isMfaEnabled());
        assertEquals(123456L, user.getMfaLastStep());
        verify(userRepository).save(user);
        verify(mfaRecoveryCodeRepository).deleteAllByUserId(userId);
        verify(mfaRecoveryCodeRepository, times(2)).save(any(MfaRecoveryCode.class));
    }

    @Test
    void confirmEnrollmentAlreadyEnabledThrowsException() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(true);

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, () -> mfaService.confirmEnrollment(user, "123456"));
        assertEquals("MFA is already enabled", ex.getMessage());
        assertEquals("MFA_ALREADY_ENABLED", ex.getCode());
    }

    @Test
    void confirmEnrollmentNotInitiatedSecretNullThrowsException() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(false);
        user.setMfaSecretEnc(null);

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, () -> mfaService.confirmEnrollment(user, "123456"));
        assertEquals("MFA enrollment not initiated", ex.getMessage());
        assertEquals("INVALID_MFA_CODE", ex.getCode());
    }

    @Test
    void confirmEnrollmentInvalidCodeThrowsException() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(false);
        user.setMfaSecretEnc("encrypted-secret");

        when(totpService.getMatchingStep("encrypted-secret", "wrong")).thenReturn(null);

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, () -> mfaService.confirmEnrollment(user, "wrong"));
        assertEquals("Invalid MFA code", ex.getMessage());
        assertEquals("INVALID_MFA_CODE", ex.getCode());
    }

    @Test
    void disableMfaSuccess() {
        UUID userId = UUID.randomUUID();
        org.springframework.security.crypto.password.PasswordEncoder encoder =
                new Argon2PasswordEncoder(16, 32, 1, 19456, 2);
        String rawPassword = "Password123!";
        String passwordHash = encoder.encode(rawPassword);

        User user = new User(userId, "test@example.com", passwordHash, "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(true);
        user.setMfaSecretEnc("encrypted-secret");
        user.setMfaLastStep(100L);

        when(totpService.getMatchingStep(anyString(), eq("123456"))).thenReturn(200L);

        assertDoesNotThrow(() -> mfaService.disableMfa(user, rawPassword, "123456"));

        assertFalse(user.isMfaEnabled());
        assertNull(user.getMfaSecretEnc());
        assertNull(user.getMfaLastStep());
        verify(userRepository, atLeastOnce()).save(user);
        verify(mfaRecoveryCodeRepository).deleteAllByUserId(userId);
    }

    @Test
    void disableMfaNotEnabledThrowsException() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(false);

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, 
                () -> mfaService.disableMfa(user, "password", "123456"));
        assertEquals("MFA is not enabled", ex.getMessage());
        assertEquals("INVALID_CREDENTIALS", ex.getCode());
    }

    @Test
    void disableMfaInvalidPasswordThrowsException() {
        UUID userId = UUID.randomUUID();
        org.springframework.security.crypto.password.PasswordEncoder encoder =
                new Argon2PasswordEncoder(16, 32, 1, 19456, 2);
        String passwordHash = encoder.encode("Password123!");

        User user = new User(userId, "test@example.com", passwordHash, "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(true);

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, 
                () -> mfaService.disableMfa(user, "WrongPassword", "123456"));
        assertEquals("Invalid credentials", ex.getMessage());
        assertEquals("INVALID_CREDENTIALS", ex.getCode());
    }

    @Test
    void disableMfaInvalidTotpCodeThrowsException() {
        UUID userId = UUID.randomUUID();
        org.springframework.security.crypto.password.PasswordEncoder encoder =
                new Argon2PasswordEncoder(16, 32, 1, 19456, 2);
        String rawPassword = "Password123!";
        String passwordHash = encoder.encode(rawPassword);

        User user = new User(userId, "test@example.com", passwordHash, "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(true);
        user.setMfaSecretEnc("encrypted-secret");

        lenient().when(totpService.getMatchingStep(anyString(), eq("wrong"))).thenReturn(null);
        lenient().when(cryptoService.sha256Hex("wrong")).thenReturn("hash-wrong");
        when(mfaRecoveryCodeRepository.findByUserIdAndCodeHash(userId, "hash-wrong")).thenReturn(Optional.empty());

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, 
                () -> mfaService.disableMfa(user, rawPassword, "wrong"));
        assertEquals("Invalid MFA code", ex.getMessage());
        assertEquals("INVALID_MFA_CODE", ex.getCode());
    }

    @Test
    void verifyTotpOrRecoveryCodeWithValidTotpSuccess() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(true);
        user.setMfaSecretEnc("encrypted-secret");
        user.setMfaLastStep(100L);

        when(totpService.getMatchingStep("encrypted-secret", "123456")).thenReturn(150L);

        boolean verified = mfaService.verifyTotpOrRecoveryCode(user, "123456");

        assertTrue(verified);
        assertEquals(150L, user.getMfaLastStep());
        verify(userRepository).save(user);
    }

    @Test
    void verifyTotpOrRecoveryCodeReplayProtectionFails() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaEnabled(true);
        user.setMfaSecretEnc("encrypted-secret");
        user.setMfaLastStep(150L);

        when(totpService.getMatchingStep("encrypted-secret", "123456")).thenReturn(150L);

        boolean verified = mfaService.verifyTotpOrRecoveryCode(user, "123456");

        assertFalse(verified);
        verify(userRepository, never()).save(user);
    }

    @Test
    void verifyTotpOrRecoveryCodeWithValidRecoveryCodeSuccess() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaSecretEnc("encrypted-secret");

        lenient().when(totpService.getMatchingStep(anyString(), anyString())).thenReturn(null);
        when(cryptoService.sha256Hex("recoverycode")).thenReturn("hash-code");

        MfaRecoveryCode recoveryCode = new MfaRecoveryCode(UUID.randomUUID(), user, "hash-code");
        recoveryCode.setUsedAt(null);

        when(mfaRecoveryCodeRepository.findByUserIdAndCodeHash(userId, "hash-code")).thenReturn(Optional.of(recoveryCode));

        boolean verified = mfaService.verifyTotpOrRecoveryCode(user, "recoverycode");

        assertTrue(verified);
        assertNotNull(recoveryCode.getUsedAt());
        verify(mfaRecoveryCodeRepository).save(recoveryCode);
    }

    @Test
    void verifyTotpOrRecoveryCodeAlreadyUsedRecoveryCodeFails() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaSecretEnc(null);

        when(cryptoService.sha256Hex("recoverycode")).thenReturn("hash-code");

        MfaRecoveryCode recoveryCode = new MfaRecoveryCode(UUID.randomUUID(), user, "hash-code");
        recoveryCode.setUsedAt(Instant.now());

        when(mfaRecoveryCodeRepository.findByUserIdAndCodeHash(userId, "hash-code")).thenReturn(Optional.of(recoveryCode));

        boolean verified = mfaService.verifyTotpOrRecoveryCode(user, "recoverycode");

        assertFalse(verified);
        verify(mfaRecoveryCodeRepository, never()).save(recoveryCode);
    }

    @Test
    void verifyTotpOrRecoveryCodeBlankOrNullCodeReturnsFalse() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());

        assertFalse(mfaService.verifyTotpOrRecoveryCode(user, null));
        assertFalse(mfaService.verifyTotpOrRecoveryCode(user, "   "));
    }

    @Test
    void createMfaChallengeSuccess() {
        UUID userId = UUID.randomUUID();
        when(cryptoService.generateRandomBase64Url(32)).thenReturn("random-mfa-token");
        when(cryptoService.sha256Hex("random-mfa-token")).thenReturn("token-hash");

        String token = mfaService.createMfaChallenge(userId);

        assertEquals("random-mfa-token", token);
        verify(redisService).set(eq("mfa:token-hash"), eq(userId.toString()), eq(Duration.ofMinutes(5)));
    }

    @Test
    void validateAndConsumeMfaChallengeSuccess() {
        UUID userId = UUID.randomUUID();
        String mfaToken = "valid-token";
        String tokenHash = "valid-hash";

        when(cryptoService.sha256Hex(mfaToken)).thenReturn(tokenHash);
        when(redisService.hasKey("mfa:" + tokenHash)).thenReturn(true);
        when(redisService.incrementAndExpire("mfa:attempts:" + tokenHash, Duration.ofMinutes(5))).thenReturn(1L);
        when(redisService.get("mfa:" + tokenHash)).thenReturn(userId.toString());

        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        user.setMfaSecretEnc("encrypted-secret");
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(totpService.getMatchingStep("encrypted-secret", "123456")).thenReturn(500L);

        UUID resultUserId = mfaService.validateAndConsumeMfaChallenge(mfaToken, "123456");

        assertEquals(userId, resultUserId);
        verify(redisService).delete("mfa:" + tokenHash);
        verify(redisService).delete("mfa:attempts:" + tokenHash);
    }

    @Test
    void validateAndConsumeMfaChallengeNullOrBlankTokenThrowsException() {
        MfaService.MfaException ex1 = assertThrows(MfaService.MfaException.class, 
                () -> mfaService.validateAndConsumeMfaChallenge(null, "123456"));
        assertEquals("INVALID_MFA_CODE", ex1.getCode());

        MfaService.MfaException ex2 = assertThrows(MfaService.MfaException.class, 
                () -> mfaService.validateAndConsumeMfaChallenge("   ", "123456"));
        assertEquals("INVALID_MFA_CODE", ex2.getCode());
    }

    @Test
    void validateAndConsumeMfaChallengeExpiredOrMissingKeyThrowsException() {
        String mfaToken = "expired-token";
        String tokenHash = "expired-hash";

        when(cryptoService.sha256Hex(mfaToken)).thenReturn(tokenHash);
        when(redisService.hasKey("mfa:" + tokenHash)).thenReturn(false);

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, 
                () -> mfaService.validateAndConsumeMfaChallenge(mfaToken, "123456"));
        assertEquals("MFA session expired or invalid", ex.getMessage());
        assertEquals("INVALID_MFA_CODE", ex.getCode());
    }

    @Test
    void validateAndConsumeMfaChallengeRateLimitedThrowsException() {
        String mfaToken = "spam-token";
        String tokenHash = "spam-hash";

        when(cryptoService.sha256Hex(mfaToken)).thenReturn(tokenHash);
        when(redisService.hasKey("mfa:" + tokenHash)).thenReturn(true);
        when(redisService.incrementAndExpire("mfa:attempts:" + tokenHash, Duration.ofMinutes(5))).thenReturn(6L);

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, 
                () -> mfaService.validateAndConsumeMfaChallenge(mfaToken, "123456"));
        assertEquals("Too many failed MFA attempts", ex.getMessage());
        assertEquals("RATE_LIMITED", ex.getCode());
        verify(redisService).delete("mfa:" + tokenHash);
        verify(redisService).delete("mfa:attempts:" + tokenHash);
    }

    @Test
    void validateAndConsumeMfaChallengeUserIdNullInRedisThrowsException() {
        String mfaToken = "token";
        String tokenHash = "hash";

        when(cryptoService.sha256Hex(mfaToken)).thenReturn(tokenHash);
        when(redisService.hasKey("mfa:" + tokenHash)).thenReturn(true);
        when(redisService.incrementAndExpire("mfa:attempts:" + tokenHash, Duration.ofMinutes(5))).thenReturn(1L);
        when(redisService.get("mfa:" + tokenHash)).thenReturn(null);

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, 
                () -> mfaService.validateAndConsumeMfaChallenge(mfaToken, "123456"));
        assertEquals("MFA session expired or invalid", ex.getMessage());
        assertEquals("INVALID_MFA_CODE", ex.getCode());
    }

    @Test
    void validateAndConsumeMfaChallengeUserNotFoundThrowsException() {
        UUID userId = UUID.randomUUID();
        String mfaToken = "token";
        String tokenHash = "hash";

        when(cryptoService.sha256Hex(mfaToken)).thenReturn(tokenHash);
        when(redisService.hasKey("mfa:" + tokenHash)).thenReturn(true);
        when(redisService.incrementAndExpire("mfa:attempts:" + tokenHash, Duration.ofMinutes(5))).thenReturn(1L);
        when(redisService.get("mfa:" + tokenHash)).thenReturn(userId.toString());
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, 
                () -> mfaService.validateAndConsumeMfaChallenge(mfaToken, "123456"));
        assertEquals("User not found", ex.getMessage());
        assertEquals("INVALID_MFA_CODE", ex.getCode());
    }

    @Test
    void validateAndConsumeMfaChallengeInvalidCodeThrowsException() {
        UUID userId = UUID.randomUUID();
        String mfaToken = "token";
        String tokenHash = "hash";

        when(cryptoService.sha256Hex(mfaToken)).thenReturn(tokenHash);
        when(redisService.hasKey("mfa:" + tokenHash)).thenReturn(true);
        when(redisService.incrementAndExpire("mfa:attempts:" + tokenHash, Duration.ofMinutes(5))).thenReturn(1L);
        when(redisService.get("mfa:" + tokenHash)).thenReturn(userId.toString());

        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, Instant.now(), Instant.now(), Instant.now());
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        lenient().when(totpService.getMatchingStep(any(), eq("wrong"))).thenReturn(null);
        when(cryptoService.sha256Hex("wrong")).thenReturn("hash-wrong");
        when(mfaRecoveryCodeRepository.findByUserIdAndCodeHash(userId, "hash-wrong")).thenReturn(Optional.empty());

        MfaService.MfaException ex = assertThrows(MfaService.MfaException.class, 
                () -> mfaService.validateAndConsumeMfaChallenge(mfaToken, "wrong"));
        assertEquals("Invalid MFA code", ex.getMessage());
        assertEquals("INVALID_MFA_CODE", ex.getCode());
    }
}
