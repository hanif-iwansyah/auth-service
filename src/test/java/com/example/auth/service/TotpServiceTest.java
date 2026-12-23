package com.example.auth.service;

import com.example.auth.infra.CryptoService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class TotpServiceTest {

    @Mock
    private CryptoService cryptoService;

    private Clock clock;
    private TotpService totpService;

    private final String testSecretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    private final String encryptedSecret = "encrypted-secret-base32";

    @BeforeEach
    void setUp() {
        Instant fixedInstant = Instant.ofEpochSecond(1111111109L);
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
    void getOtpauthUriWithEmailAndSecret() {
        String uri = totpService.getOtpauthUri("user@example.com", "ABCDEF");
        assertNotNull(uri);
        assertTrue(uri.startsWith("otpauth://totp/AuthService:user%40example.com?secret=ABCDEF&issuer=AuthService&algorithm=SHA1&digits=6&period=30"));
    }

    @Test
    void getOtpauthUriWithNullEmailUsesDefault() {
        String uri = totpService.getOtpauthUri(null, "ABCDEF");
        assertNotNull(uri);
        assertTrue(uri.contains("otpauth://totp/AuthService:user?secret=ABCDEF"));
    }

    @Test
    void getOtpauthUriCleansColonsFromEmail() {
        String uri = totpService.getOtpauthUri("user:name@example.com", "ABCDEF");
        assertNotNull(uri);
        assertTrue(uri.contains("username%40example.com"));
    }

    @Test
    void verifyTotpReturnsFalseForInvalidInputs() {
        assertFalse(totpService.verifyTotp(null, "123456", null));
        assertFalse(totpService.verifyTotp(encryptedSecret, null, null));
        assertFalse(totpService.verifyTotp(encryptedSecret, "123", null));
    }

    @Test
    void verifyTotpWithValidCodeSuccess() {
        when(cryptoService.decrypt(encryptedSecret)).thenReturn(testSecretBase32);
        when(cryptoService.constantTimeEquals(anyString(), eq("070818"))).thenReturn(true);

        boolean result = totpService.verifyTotp(encryptedSecret, "070818", null);
        assertTrue(result);
    }

    @Test
    void verifyTotpReplayProtectionLastStepMatchFails() {
        when(cryptoService.decrypt(encryptedSecret)).thenReturn(testSecretBase32);
        long currentStep = 1111111109L / 30;

        boolean result = totpService.verifyTotp(encryptedSecret, "070818", currentStep);
        assertFalse(result);
    }

    @Test
    void getMatchingStepReturnsNullForInvalidInputs() {
        assertNull(totpService.getMatchingStep(null, "123456"));
        assertNull(totpService.getMatchingStep(encryptedSecret, null));
        assertNull(totpService.getMatchingStep(encryptedSecret, "123"));
    }

    @Test
    void getMatchingStepReturnsStepWhenCodeMatches() {
        when(cryptoService.decrypt(encryptedSecret)).thenReturn(testSecretBase32);
        when(cryptoService.constantTimeEquals(anyString(), eq("070818"))).thenReturn(true);

        Long matchedStep = totpService.getMatchingStep(encryptedSecret, "070818");
        assertNotNull(matchedStep);
    }

    @Test
    void getMatchingStepReturnsNullWhenNoMatch() {
        when(cryptoService.decrypt(encryptedSecret)).thenReturn(testSecretBase32);
        when(cryptoService.constantTimeEquals(anyString(), anyString())).thenReturn(false);

        Long matchedStep = totpService.getMatchingStep(encryptedSecret, "000000");
        assertNull(matchedStep);
    }

    @Test
    void generateRecoveryCodesReturnsTenCodes() {
        when(cryptoService.generateRandomBase64Url(7)).thenReturn("abcdefghijklmnopqrstuvwxyz");

        List<String> codes = totpService.generateRecoveryCodes();
        assertNotNull(codes);
        assertEquals(10, codes.size());
        for (String code : codes) {
            assertEquals(10, code.length());
        }
        verify(cryptoService, times(10)).generateRandomBase64Url(7);
    }
}
