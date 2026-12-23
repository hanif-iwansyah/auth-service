package com.example.auth.service;

import com.example.auth.domain.Enums;
import com.example.auth.domain.MfaRecoveryCode;
import com.example.auth.domain.User;
import com.example.auth.exception.ApiException;
import com.example.auth.infra.CryptoService;
import com.example.auth.repository.MfaRecoveryCodeRepository;
import com.example.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.http.HttpStatus;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class MfaServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private MfaRecoveryCodeRepository mfaRecoveryCodeRepository;

    @Mock
    private TotpService totpService;

    @Mock
    private CryptoService cryptoService;

    private Clock clock;
    private MfaService mfaService;

    private final UUID userId = UUID.randomUUID();
    private final Instant fixedInstant = Instant.parse("2026-01-01T12:00:00Z");

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));
        mfaService = new MfaService(
                userRepository,
                mfaRecoveryCodeRepository,
                totpService,
                cryptoService,
                clock
        );
    }

    @Test
    void enrollSuccess() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(false);

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(totpService.generateNewSecret()).thenReturn("SECRETPLAIN123");
        when(cryptoService.encrypt("SECRETPLAIN123")).thenReturn("ENCRYPTEDSECRET");
        when(totpService.getOtpauthUri("test@example.com", "SECRETPLAIN123", "AuthIssuer"))
                .thenReturn("otpauth://totp/...");

        MfaService.EnrollmentResult result = mfaService.enroll(userId, "AuthIssuer");

        assertNotNull(result);
        assertEquals("SECRETPLAIN123", result.secret());
        assertEquals("otpauth://totp/...", result.otpauthUri());
        assertEquals("ENCRYPTEDSECRET", user.getMfaSecretEnc());
        verify(userRepository).save(user);
    }

    @Test
    void enrollUserNotFoundThrowsNotFound() {
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () -> mfaService.enroll(userId, "AuthIssuer"));
        assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
        assertEquals("USER_NOT_FOUND", ex.getCode());
    }

    @Test
    void enrollAlreadyEnabledThrowsConflict() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(true);

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        ApiException ex = assertThrows(ApiException.class, () -> mfaService.enroll(userId, "AuthIssuer"));
        assertEquals(HttpStatus.CONFLICT, ex.getStatus());
        assertEquals("MFA_ALREADY_ENABLED", ex.getCode());
    }

    @Test
    void confirmEnrollmentSuccess() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(false);
        user.setMfaSecretEnc("ENCRYPTEDSECRET");
        user.setMfaLastStep(100L);

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(totpService.verifyTotp("ENCRYPTEDSECRET", "123456", 100L)).thenReturn(true);
        when(totpService.getCurrentStep()).thenReturn(200L);
        when(cryptoService.secureRandomBytes(10)).thenReturn(new byte[10]);
        when(cryptoService.sha256Hex(anyString())).thenReturn("code-hash-hex");

        List<String> recoveryCodes = mfaService.confirmEnrollment(userId, "123456");

        assertNotNull(recoveryCodes);
        assertEquals(10, recoveryCodes.size());
        assertTrue(user.isMfaEnabled());
        assertEquals(200L, user.getMfaLastStep());

        verify(mfaRecoveryCodeRepository).deleteAllByUserId(userId);
        verify(mfaRecoveryCodeRepository).saveAll(any());
        verify(userRepository).save(user);
    }

    @Test
    void confirmEnrollmentUserNotFoundThrowsNotFound() {
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () -> mfaService.confirmEnrollment(userId, "123456"));
        assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
        assertEquals("USER_NOT_FOUND", ex.getCode());
    }

    @Test
    void confirmEnrollmentAlreadyEnabledThrowsConflict() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(true);

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        ApiException ex = assertThrows(ApiException.class, () -> mfaService.confirmEnrollment(userId, "123456"));
        assertEquals(HttpStatus.CONFLICT, ex.getStatus());
        assertEquals("MFA_ALREADY_ENABLED", ex.getCode());
    }

    @Test
    void confirmEnrollmentNotInitiatedThrowsBadRequest() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(false);
        user.setMfaSecretEnc(null);

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        ApiException ex = assertThrows(ApiException.class, () -> mfaService.confirmEnrollment(userId, "123456"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("INVALID_MFA_CODE", ex.getCode());
    }

    @Test
    void confirmEnrollmentInvalidTotpThrowsBadRequest() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(false);
        user.setMfaSecretEnc("ENCRYPTEDSECRET");

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(totpService.verifyTotp("ENCRYPTEDSECRET", "wrong", null)).thenReturn(false);

        ApiException ex = assertThrows(ApiException.class, () -> mfaService.confirmEnrollment(userId, "wrong"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("INVALID_MFA_CODE", ex.getCode());
    }

    @Test
    void verifyMfaCodeOrRecoveryCodeDisabledUserDoesNothing() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(false);

        assertDoesNotThrow(() -> mfaService.verifyMfaCodeOrRecoveryCode(user, "any"));
        verifyNoInteractions(totpService, cryptoService, mfaRecoveryCodeRepository);
    }

    @Test
    void verifyMfaCodeOrRecoveryCodeNullOrBlankCodeThrowsUnauthorized() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(true);

        ApiException ex1 = assertThrows(ApiException.class, () -> mfaService.verifyMfaCodeOrRecoveryCode(user, null));
        assertEquals(HttpStatus.UNAUTHORIZED, ex1.getStatus());
        assertEquals("INVALID_MFA_CODE", ex1.getCode());

        ApiException ex2 = assertThrows(ApiException.class, () -> mfaService.verifyMfaCodeOrRecoveryCode(user, "   "));
        assertEquals(HttpStatus.UNAUTHORIZED, ex2.getStatus());
        assertEquals("INVALID_MFA_CODE", ex2.getCode());
    }

    @Test
    void verifyMfaCodeOrRecoveryCodeValidTotpSuccess() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(true);
        user.setMfaSecretEnc("ENC");
        user.setMfaLastStep(10L);

        when(totpService.verifyTotp("ENC", "123456", 10L)).thenReturn(true);
        when(totpService.getCurrentStep()).thenReturn(11L);

        assertDoesNotThrow(() -> mfaService.verifyMfaCodeOrRecoveryCode(user, "123456"));
        assertEquals(11L, user.getMfaLastStep());
        verify(userRepository).save(user);
    }

    @Test
    void verifyMfaCodeOrRecoveryCodeValidRecoveryCodeSuccess() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(true);
        user.setMfaSecretEnc("ENC");

        when(cryptoService.sha256Hex("RECOVERYCODE")).thenReturn("rec-hash");

        MfaRecoveryCode recoveryCode = new MfaRecoveryCode(UUID.randomUUID(), user, "rec-hash");
        recoveryCode.setUsedAt(null);

        when(mfaRecoveryCodeRepository.findByUserIdAndCodeHash(userId, "rec-hash"))
                .thenReturn(Optional.of(recoveryCode));

        assertDoesNotThrow(() -> mfaService.verifyMfaCodeOrRecoveryCode(user, "  RECOVERYCODE  "));
        assertNotNull(recoveryCode.getUsedAt());
        verify(mfaRecoveryCodeRepository).save(recoveryCode);
    }

    @Test
    void verifyMfaCodeOrRecoveryCodeInvalidCodeThrowsUnauthorized() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(true);

        when(cryptoService.sha256Hex("invalid")).thenReturn("invalid-hash");
        when(mfaRecoveryCodeRepository.findByUserIdAndCodeHash(userId, "invalid-hash"))
                .thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () -> mfaService.verifyMfaCodeOrRecoveryCode(user, "invalid"));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
        assertEquals("INVALID_MFA_CODE", ex.getCode());
    }

    @Test
    void disableSuccess() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(true);
        user.setMfaSecretEnc("ENC");
        user.setMfaLastStep(10L);

        org.springframework.security.crypto.argon2.Argon2PasswordEncoder encoder =
                org.springframework.security.crypto.argon2.Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
        user.setPasswordHash(encoder.encode("Password123!"));

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(totpService.verifyTotp("ENC", "123456", 10L)).thenReturn(true);
        when(totpService.getCurrentStep()).thenReturn(11L);

        assertDoesNotThrow(() -> mfaService.disable(userId, "Password123!", "123456"));

        assertFalse(user.isMfaEnabled());
        assertNull(user.getMfaSecretEnc());
        assertNull(user.getMfaLastStep());
        verify(userRepository, atLeast(1)).save(user);
        verify(mfaRecoveryCodeRepository).deleteAllByUserId(userId);
    }

    @Test
    void disableUserNotFoundThrowsNotFound() {
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () -> mfaService.disable(userId, "pass", "123456"));
        assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
        assertEquals("USER_NOT_FOUND", ex.getCode());
    }

    @Test
    void disableMfaNotEnabledThrowsBadRequest() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(false);

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        ApiException ex = assertThrows(ApiException.class, () -> mfaService.disable(userId, "pass", "123456"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("MFA_NOT_ENABLED", ex.getCode());
    }

    @Test
    void disableInvalidPasswordThrowsUnauthorized() {
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);
        user.setMfaEnabled(true);

        org.springframework.security.crypto.argon2.Argon2PasswordEncoder encoder =
                org.springframework.security.crypto.argon2.Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
        user.setPasswordHash(encoder.encode("CorrectPassword!"));

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        ApiException ex = assertThrows(ApiException.class, () -> mfaService.disable(userId, "WrongPassword!", "123456"));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
        assertEquals("INVALID_CREDENTIALS", ex.getCode());
    }
}
