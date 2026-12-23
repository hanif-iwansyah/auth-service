package com.example.auth.service;

import com.example.auth.infra.CryptoService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class TotpServiceTest {

    @Mock
    private CryptoService cryptoService;

    private Clock clock;
    private TotpService totpService;

    private final Instant fixedInstant = Instant.parse("2026-01-01T00:00:00Z");

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));
        totpService = new TotpService(cryptoService, clock);
    }

    @Test
    void generateNewSecretSuccess() {
        byte[] dummyBytes = new byte[20];
        when(cryptoService.secureRandomBytes(20)).thenReturn(dummyBytes);

        String secret = totpService.generateNewSecret();
        assertNotNull(secret);
        assertFalse(secret.isEmpty());
        verify(cryptoService).secureRandomBytes(20);
    }

    @Test
    void getOtpauthUriSuccess() {
        String uri = totpService.getOtpauthUri("test@example.com", "JBSWY3DPEHPK3PXP", "AuthApp");
        assertNotNull(uri);
        assertTrue(uri.startsWith("otpauth://totp/AuthApp:test%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=AuthApp&algorithm=SHA1&digits=6&period=30"));
    }

    @Test
    void getCurrentStepSuccess() {
        Long step = totpService.getCurrentStep();
        assertEquals(1767225600L / 30L, step);
    }

    @Test
    void generateTotpForTestingSuccess() {
        String secretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        String otp = totpService.generateTotpForTesting(secretBase32, fixedInstant);
        assertNotNull(otp);
        assertEquals(6, otp.length());
        assertTrue(otp.matches("\\d{6}"));
    }

    @Test
    void verifyTotpReturnsFalseWhenArgumentsAreNullOrInvalidLength() {
        assertFalse(totpService.verifyTotp(null, "123456", null));
        assertFalse(totpService.verifyTotp("encrypted", null, null));
        assertFalse(totpService.verifyTotp("encrypted", "123", null));
        assertFalse(totpService.verifyTotp("encrypted", "1234567", null));
    }

    @Test
    void verifyTotpSuccessCurrentStep() {
        String secretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        String validOtp = totpService.generateTotpForTesting(secretBase32, fixedInstant);

        when(cryptoService.decrypt("encrypted-secret")).thenReturn(secretBase32);
        when(cryptoService.constantTimeEquals(eq(validOtp), eq(validOtp))).thenReturn(true);

        boolean verified = totpService.verifyTotp("encrypted-secret", validOtp, null);
        assertTrue(verified);
        verify(cryptoService).decrypt("encrypted-secret");
    }

    @Test
    void verifyTotpSuccessPreviousStep() {
        String secretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        Instant previousInstant = fixedInstant.minusSeconds(30);
        String previousOtp = totpService.generateTotpForTesting(secretBase32, previousInstant);

        when(cryptoService.decrypt("encrypted-secret")).thenReturn(secretBase32);
        when(cryptoService.constantTimeEquals(anyString(), eq(previousOtp))).thenReturn(true);

        boolean verified = totpService.verifyTotp("encrypted-secret", previousOtp, null);
        assertTrue(verified);
    }

    @Test
    void verifyTotpFailsWhenLastStepExceedsOrEqualsStep() {
        String secretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        String validOtp = totpService.generateTotpForTesting(secretBase32, fixedInstant);
        long currentStep = fixedInstant.getEpochSecond() / 30;

        when(cryptoService.decrypt("encrypted-secret")).thenReturn(secretBase32);

        boolean verified = totpService.verifyTotp("encrypted-secret", validOtp, currentStep);
        assertFalse(verified);
    }

    @Test
    void verifyTotpReturnsFalseWhenCodeDoesNotMatch() {
        String secretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        when(cryptoService.decrypt("encrypted-secret")).thenReturn(secretBase32);
        when(cryptoService.constantTimeEquals(anyString(), eq("999999"))).thenReturn(false);

        boolean verified = totpService.verifyTotp("encrypted-secret", "999999", null);
        assertFalse(verified);
    }
}
