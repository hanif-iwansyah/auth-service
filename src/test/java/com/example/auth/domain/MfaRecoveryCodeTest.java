package com.example.auth.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class MfaRecoveryCodeTest {

    @Test
    void testMfaRecoveryCodeParameterizedConstructorAndGetters() {
        UUID id = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();

        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, now, now, now);

        MfaRecoveryCode recoveryCode = new MfaRecoveryCode(
                id,
                user,
                "e".repeat(64)
        );

        assertEquals(id, recoveryCode.getId());
        assertEquals(user, recoveryCode.getUser());
        assertEquals("e".repeat(64), recoveryCode.getCodeHash());
        assertNull(recoveryCode.getUsedAt());
    }

    @Test
    void testMfaRecoveryCodeSettersAndMutations() {
        UUID id = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();

        User user = new User(userId, "user@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, now, now, now);

        MfaRecoveryCode recoveryCode = new MfaRecoveryCode();
        recoveryCode.setId(id);
        recoveryCode.setUser(user);
        recoveryCode.setCodeHash("f".repeat(64));
        recoveryCode.setUsedAt(now);

        assertEquals(id, recoveryCode.getId());
        assertEquals(user, recoveryCode.getUser());
        assertEquals("f".repeat(64), recoveryCode.getCodeHash());
        assertEquals(now, recoveryCode.getUsedAt());
    }
}
