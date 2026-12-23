package com.example.auth.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class UserTest {

    @Test
    void testUserParameterizedConstructorAndGetters() {
        UUID id = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(
                id,
                "test@example.com",
                "hashedpassword",
                "Test User",
                Enums.UserStatus.ACTIVE,
                now,
                now,
                now
        );

        assertEquals(id, user.getId());
        assertEquals("test@example.com", user.getEmail());
        assertEquals("hashedpassword", user.getPasswordHash());
        assertEquals("Test User", user.getDisplayName());
        assertEquals(Enums.UserStatus.ACTIVE, user.getStatus());
        assertEquals(0, user.getFailedAttempts());
        assertEquals(0, user.getLockLevel());
        assertNull(user.getLockedUntil());
        assertFalse(user.isMfaEnabled());
        assertNull(user.getMfaSecretEnc());
        assertNull(user.getMfaLastStep());
        assertEquals(now, user.getPasswordChangedAt());
        assertEquals(0L, user.getVersion());
        assertEquals(now, user.getCreatedAt());
        assertEquals(now, user.getUpdatedAt());
        assertNotNull(user.getRoles());
        assertTrue(user.getRoles().isEmpty());
    }

    @Test
    void testUserSettersAndMutations() {
        UUID id = UUID.randomUUID();
        Instant now = Instant.now();
        Instant future = now.plusSeconds(3600);

        User user = new User();
        user.setId(id);
        user.setEmail("user@example.com");
        user.setPasswordHash("hash123");
        user.setDisplayName("Display");
        user.setStatus(Enums.UserStatus.PENDING_VERIFICATION);
        user.setFailedAttempts(3);
        user.setLockLevel(1);
        user.setLockedUntil(future);
        user.setMfaEnabled(true);
        user.setMfaSecretEnc("secretenc");
        user.setMfaLastStep(12345L);
        user.setPasswordChangedAt(now);
        user.setVersion(5L);
        user.setCreatedAt(now);
        user.setUpdatedAt(now);

        Set<Enums.Role> roles = new HashSet<>();
        roles.add(Enums.Role.ADMIN);
        user.setRoles(roles);

        assertEquals(id, user.getId());
        assertEquals("user@example.com", user.getEmail());
        assertEquals("hash123", user.getPasswordHash());
        assertEquals("Display", user.getDisplayName());
        assertEquals(Enums.UserStatus.PENDING_VERIFICATION, user.getStatus());
        assertEquals(3, user.getFailedAttempts());
        assertEquals(1, user.getLockLevel());
        assertEquals(future, user.getLockedUntil());
        assertTrue(user.isMfaEnabled());
        assertEquals("secretenc", user.getMfaSecretEnc());
        assertEquals(12345L, user.getMfaLastStep());
        assertEquals(now, user.getPasswordChangedAt());
        assertEquals(5L, user.getVersion());
        assertEquals(now, user.getCreatedAt());
        assertEquals(now, user.getUpdatedAt());
        assertEquals(1, user.getRoles().size());
        assertTrue(user.getRoles().contains(Enums.Role.ADMIN));
    }
}
