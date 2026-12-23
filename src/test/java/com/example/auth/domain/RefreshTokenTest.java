package com.example.auth.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class RefreshTokenTest {

    @Test
    void testRefreshTokenParameterizedConstructorAndGetters() {
        UUID id = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        Instant now = Instant.now();
        Instant expires = now.plusSeconds(3600);

        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, now, now, now);

        RefreshToken token = new RefreshToken(
                id,
                user,
                familyId,
                "a".repeat(64),
                "Device-1",
                "127.0.0.1",
                "Mozilla/5.0",
                now,
                now,
                expires
        );

        assertEquals(id, token.getId());
        assertEquals(user, token.getUser());
        assertEquals(familyId, token.getFamilyId());
        assertEquals("a".repeat(64), token.getTokenHash());
        assertEquals("Device-1", token.getDeviceName());
        assertEquals("127.0.0.1", token.getIpAddress());
        assertEquals("Mozilla/5.0", token.getUserAgent());
        assertEquals(now, token.getCreatedAt());
        assertEquals(now, token.getLastUsedAt());
        assertEquals(expires, token.getExpiresAt());
        assertNull(token.getRevokedAt());
        assertNull(token.getReplacedBy());
    }

    @Test
    void testRefreshTokenSettersAndMutations() {
        UUID id = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        UUID replacedById = UUID.randomUUID();
        Instant now = Instant.now();
        Instant expires = now.plusSeconds(7200);

        User user = new User(userId, "user@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, now, now, now);

        RefreshToken token = new RefreshToken();
        token.setId(id);
        token.setUser(user);
        token.setFamilyId(familyId);
        token.setTokenHash("b".repeat(64));
        token.setDeviceName("Phone");
        token.setIpAddress("192.168.1.1");
        token.setUserAgent("AppAgent");
        token.setCreatedAt(now);
        token.setLastUsedAt(now);
        token.setExpiresAt(expires);
        token.setRevokedAt(now);
        token.setReplacedBy(replacedById);

        assertEquals(id, token.getId());
        assertEquals(user, token.getUser());
        assertEquals(familyId, token.getFamilyId());
        assertEquals("b".repeat(64), token.getTokenHash());
        assertEquals("Phone", token.getDeviceName());
        assertEquals("192.168.1.1", token.getIpAddress());
        assertEquals("AppAgent", token.getUserAgent());
        assertEquals(now, token.getCreatedAt());
        assertEquals(now, token.getLastUsedAt());
        assertEquals(expires, token.getExpiresAt());
        assertEquals(now, token.getRevokedAt());
        assertEquals(replacedById, token.getReplacedBy());
    }
}
