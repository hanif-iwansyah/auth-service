package com.example.auth.service;

import com.example.auth.config.AuthProperties;
import com.example.auth.domain.Enums;
import com.example.auth.domain.SigningKey;
import com.example.auth.infra.CryptoService;
import tools.jackson.databind.json.JsonMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class JwtTokenServiceTest {

    @Mock
    private SigningKeyService signingKeyService;

    @Mock
    private CryptoService cryptoService;

    @Mock
    private AuthProperties authProperties;

    private JsonMapper jsonMapper;
    private Clock clock;
    private JwtTokenService jwtTokenService;

    private final Instant fixedInstant = Instant.parse("2026-01-01T12:00:00Z");
    private PrivateKey testPrivateKey;
    private String encryptedPrivateKeyBase64;

    @BeforeEach
    void setUp() throws Exception {
        jsonMapper = JsonMapper.builder().build();
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));

        jwtTokenService = new JwtTokenService(
                signingKeyService,
                cryptoService,
                authProperties,
                jsonMapper,
                clock
        );

        // Generate a real EC P-256 key pair for signing tests
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = generator.generateKeyPair();
        testPrivateKey = keyPair.getPrivate();

        byte[] pkcs8Bytes = testPrivateKey.getEncoded();
        String pkcs8Base64 = Base64.getEncoder().encodeToString(pkcs8Bytes);
        encryptedPrivateKeyBase64 = "encrypted-pk-base64";
    }

    @Test
    void generateAccessTokenSuccess() {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        Set<String> roles = Set.of("USER");
        List<String> amr = List.of("pwd", "mfa");
        Instant authTime = fixedInstant.minusSeconds(300);

        SigningKey activeKey = new SigningKey(
                "kid-test-123",
                "ES256",
                "{\"kty\":\"EC\"}",
                encryptedPrivateKeyBase64,
                Enums.SigningKeyStatus.ACTIVE,
                fixedInstant
        );

        when(signingKeyService.getActiveSigningKey()).thenReturn(Optional.of(activeKey));
        when(cryptoService.decrypt(encryptedPrivateKeyBase64)).thenReturn(
                Base64.getEncoder().encodeToString(testPrivateKey.getEncoded())
        );
        when(authProperties.accessTokenLifetimeMinutes()).thenReturn(10);
        when(authProperties.issuer()).thenReturn("https://auth.example.com");
        when(authProperties.audience()).thenReturn("https://api.example.com");

        JwtTokenService.IssuedAccessToken issued = jwtTokenService.generateAccessToken(
                userId, sessionId, roles, amr, authTime
        );

        assertNotNull(issued);
        assertNotNull(issued.accessToken());
        assertNotNull(issued.jti());
        assertEquals(600L, issued.expiresIn());

        // JWT should have 3 parts separated by dots
        String[] parts = issued.accessToken().split("\\.");
        assertEquals(3, parts.length);
    }

    @Test
    void generateAccessTokenWithoutAuthTimeUsesNow() {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        Set<String> roles = Set.of("USER");
        List<String> amr = List.of("pwd");

        SigningKey activeKey = new SigningKey(
                "kid-test-123",
                "ES256",
                "{\"kty\":\"EC\"}",
                encryptedPrivateKeyBase64,
                Enums.SigningKeyStatus.ACTIVE,
                fixedInstant
        );

        when(signingKeyService.getActiveSigningKey()).thenReturn(Optional.of(activeKey));
        when(cryptoService.decrypt(encryptedPrivateKeyBase64)).thenReturn(
                Base64.getEncoder().encodeToString(testPrivateKey.getEncoded())
        );
        when(authProperties.accessTokenLifetimeMinutes()).thenReturn(15);
        when(authProperties.issuer()).thenReturn("https://auth.example.com");
        when(authProperties.audience()).thenReturn("https://api.example.com");

        JwtTokenService.IssuedAccessToken issued = jwtTokenService.generateAccessToken(
                userId, sessionId, roles, amr, null
        );

        assertNotNull(issued);
        assertNotNull(issued.accessToken());
        assertEquals(900L, issued.expiresIn());
    }

    @Test
    void generateAccessTokenNoActiveKeyThrowsRuntimeException() {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        Set<String> roles = Set.of("USER");
        List<String> amr = List.of("pwd");

        when(signingKeyService.getActiveSigningKey()).thenReturn(Optional.empty());

        RuntimeException ex = assertThrows(RuntimeException.class, () ->
                jwtTokenService.generateAccessToken(userId, sessionId, roles, amr, fixedInstant)
        );

        assertEquals("No active signing key available", ex.getMessage());
    }

    @Test
    void generateAccessTokenPrivateKeyDecryptionFailureThrowsRuntimeException() {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        Set<String> roles = Set.of("USER");
        List<String> amr = List.of("pwd");

        SigningKey activeKey = new SigningKey(
                "kid-test-123",
                "ES256",
                "{\"kty\":\"EC\"}",
                "bad-encrypted-key",
                Enums.SigningKeyStatus.ACTIVE,
                fixedInstant
        );

        when(signingKeyService.getActiveSigningKey()).thenReturn(Optional.of(activeKey));
        when(cryptoService.decrypt("bad-encrypted-key")).thenThrow(new RuntimeException("Decryption failed"));

        RuntimeException ex = assertThrows(RuntimeException.class, () ->
                jwtTokenService.generateAccessToken(userId, sessionId, roles, amr, fixedInstant)
        );

        assertEquals("Failed to generate JWT access token", ex.getMessage());
        assertNotNull(ex.getCause());
    }
}
