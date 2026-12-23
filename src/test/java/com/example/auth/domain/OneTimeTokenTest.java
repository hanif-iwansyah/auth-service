package com.example.auth.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class OneTimeTokenTest {

    @Test
    void testOneTimeTokenParameterizedConstructorAndGetters() {
        UUID id = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        Instant expires = now.plusSeconds(900);

        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, now, now, now);

        OneTimeToken token = new OneTimeToken(
                id,
                user,
                Enums.OneTimeTokenPurpose.EMAIL_VERIFICATION,
                "c".repeat(64),
                expires,
                now
        );

        assertEquals(id, token.getId());
        assertEquals(user, token.getUser());
        assertEquals(Enums.OneTimeTokenPurpose.EMAIL_VERIFICATION, token.getPurpose());
        assertEquals("c".repeat(64), token.getTokenHash());
        assertEquals(expires, token.getExpiresAt());
        assertNull(token.getUsedAt());
        assertEquals(now, token.getCreatedAt());
    }

    @Test
    void testOneTimeTokenSettersAndMutations() {
        UUID id = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        Instant expires = now.plusSeconds(1800);

        User user = new User(userId, "user@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, now, now, now);

        OneTimeToken token = new OneTimeToken();
        token.setId(id);
        token.setUser(user);
        token.setPurpose(Enums.OneTimeTokenPurpose.PASSWORD_RESET);
        token.setTokenHash("d".repeat(64));
        token.setExpiresAt(expires);
        token.setUsedAt(now);
        token.setCreatedAt(now);

        assertEquals(id, token.getId());
        assertEquals(user, token.getUser());
        assertEquals(Enums.OneTimeTokenPurpose.PASSWORD_RESET, token.getPurpose());
        assertEquals("d".repeat(64), token.getTokenHash());
        assertEquals(expires, token.getExpiresAt());
        assertEquals(now, token.getUsedAt());
        assertEquals(now, token.getCreatedAt());
    }
}
