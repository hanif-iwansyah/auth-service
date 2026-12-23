package com.example.auth.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class SigningKeyTest {

    @Test
    void testSigningKeyParameterizedConstructorAndGetters() {
        Instant now = Instant.now();
        SigningKey key = new SigningKey(
                "kid-1234",
                "RS256",
                "{\"kty\":\"RSA\"}",
                "encrypted-private-key",
                Enums.SigningKeyStatus.ACTIVE,
                now
        );

        assertEquals("kid-1234", key.getKid());
        assertEquals("RS256", key.getAlgorithm());
        assertEquals("{\"kty\":\"RSA\"}", key.getPublicJwk());
        assertEquals("encrypted-private-key", key.getPrivateKeyEnc());
        assertEquals(Enums.SigningKeyStatus.ACTIVE, key.getStatus());
        assertEquals(now, key.getCreatedAt());
        assertNull(key.getRetiredAt());
    }

    @Test
    void testSigningKeySettersAndMutations() {
        Instant now = Instant.now();
        Instant retired = now.plusSeconds(86400);

        SigningKey key = new SigningKey();
        key.setKid("kid-5678");
        key.setAlgorithm("ES256");
        key.setPublicJwk("{\"kty\":\"EC\"}");
        key.setPrivateKeyEnc("enc-pk");
        key.setStatus(Enums.SigningKeyStatus.RETIRED);
        key.setCreatedAt(now);
        key.setRetiredAt(retired);

        assertEquals("kid-5678", key.getKid());
        assertEquals("ES256", key.getAlgorithm());
        assertEquals("{\"kty\":\"EC\"}", key.getPublicJwk());
        assertEquals("enc-pk", key.getPrivateKeyEnc());
        assertEquals(Enums.SigningKeyStatus.RETIRED, key.getStatus());
        assertEquals(now, key.getCreatedAt());
        assertEquals(retired, key.getRetiredAt());
    }
}
