package com.example.auth.security;

import com.example.auth.infra.RedisService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class JwtRevocationValidatorTest {

    @Mock
    private RedisService redisService;

    private JwtRevocationValidator jwtRevocationValidator;

    @BeforeEach
    void setUp() {
        jwtRevocationValidator = new JwtRevocationValidator(redisService);
    }

    @Test
    void validateSuccessWhenNoJtiAndNoUvtAndValidToken() {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject("user-123")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        when(redisService.get("uvt:user-123")).thenReturn(null);

        OAuth2TokenValidatorResult result = jwtRevocationValidator.validate(jwt);

        assertNotNull(result);
        assertFalse(result.hasErrors());
        verify(redisService).get("uvt:user-123");
    }

    @Test
    void validateFailureWhenJtiRevoked() {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .claim("jti", "jti-revoked-123")
                .subject("user-123")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        when(redisService.hasKey("revoked:jti:jti-revoked-123")).thenReturn(true);

        OAuth2TokenValidatorResult result = jwtRevocationValidator.validate(jwt);

        assertNotNull(result);
        assertTrue(result.hasErrors());
        assertEquals("INVALID_TOKEN", result.getErrors().iterator().next().getErrorCode());
        assertEquals("Access token has been revoked", result.getErrors().iterator().next().getDescription());
        verify(redisService).hasKey("revoked:jti:jti-revoked-123");
        verify(redisService, never()).get(anyString());
    }

    @Test
    void validateSuccessWhenJtiPresentButNotRevoked() {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .claim("jti", "jti-valid-123")
                .subject("user-123")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        when(redisService.hasKey("revoked:jti:jti-valid-123")).thenReturn(false);
        when(redisService.get("uvt:user-123")).thenReturn(null);

        OAuth2TokenValidatorResult result = jwtRevocationValidator.validate(jwt);

        assertNotNull(result);
        assertFalse(result.hasErrors());
        verify(redisService).hasKey("revoked:jti:jti-valid-123");
        verify(redisService).get("uvt:user-123");
    }

    @Test
    void validateFailureWhenIssuedAtBeforeUvtEpoch() {
        Instant issuedAt = Instant.ofEpochSecond(1000L);
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject("user-123")
                .issuedAt(issuedAt)
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        // UVT epoch is 2000, token issued at 1000 (before UVT)
        when(redisService.get("uvt:user-123")).thenReturn("2000");

        OAuth2TokenValidatorResult result = jwtRevocationValidator.validate(jwt);

        assertNotNull(result);
        assertTrue(result.hasErrors());
        assertEquals("INVALID_TOKEN", result.getErrors().iterator().next().getErrorCode());
        assertEquals("Access token issued before user security version timestamp", result.getErrors().iterator().next().getDescription());
        verify(redisService).get("uvt:user-123");
    }

    @Test
    void validateSuccessWhenIssuedAtAfterOrEqualUvtEpoch() {
        Instant issuedAt = Instant.ofEpochSecond(2000L);
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject("user-123")
                .issuedAt(issuedAt)
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        when(redisService.get("uvt:user-123")).thenReturn("2000");

        OAuth2TokenValidatorResult result = jwtRevocationValidator.validate(jwt);

        assertNotNull(result);
        assertFalse(result.hasErrors());
        verify(redisService).get("uvt:user-123");
    }

    @Test
    void validateIgnoredUvtWhenNumberFormatException() {
        Instant issuedAt = Instant.ofEpochSecond(1000L);
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .subject("user-123")
                .issuedAt(issuedAt)
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        when(redisService.get("uvt:user-123")).thenReturn("not-a-number");

        OAuth2TokenValidatorResult result = jwtRevocationValidator.validate(jwt);

        assertNotNull(result);
        assertFalse(result.hasErrors());
        verify(redisService).get("uvt:user-123");
    }

    @Test
    void validateIgnoredJtiWhenBlankOrNull() {
        Jwt jwt1 = Jwt.withTokenValue("token1")
                .header("alg", "ES256")
                .claim("jti", "   ")
                .subject("user-123")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        when(redisService.get("uvt:user-123")).thenReturn(null);

        OAuth2TokenValidatorResult result1 = jwtRevocationValidator.validate(jwt1);
        assertFalse(result1.hasErrors());
        verify(redisService, never()).hasKey(startsWith("revoked:jti:"));

        Jwt jwt2 = Jwt.withTokenValue("token2")
                .header("alg", "ES256")
                .claims(claims -> claims.put("jti", null))
                .subject("user-123")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        OAuth2TokenValidatorResult result2 = jwtRevocationValidator.validate(jwt2);
        assertFalse(result2.hasErrors());
    }

    @Test
    void validateIgnoredSubjectOrIssuedAtWhenBlankOrNull() {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "ES256")
                .claims(claims -> {
                    claims.put("sub", "   ");
                    claims.put("iat", null);
                })
                .build();

        OAuth2TokenValidatorResult result = jwtRevocationValidator.validate(jwt);
        assertNotNull(result);
        assertFalse(result.hasErrors());
        verify(redisService, never()).get(startsWith("uvt:"));
    }
}
