package com.example.auth.domain;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class EnumsTest {

    @Test
    void testUserStatusValues() {
        Enums.UserStatus[] statuses = Enums.UserStatus.values();
        assertEquals(3, statuses.length);
        assertEquals(Enums.UserStatus.PENDING_VERIFICATION, Enums.UserStatus.valueOf("PENDING_VERIFICATION"));
        assertEquals(Enums.UserStatus.ACTIVE, Enums.UserStatus.valueOf("ACTIVE"));
        assertEquals(Enums.UserStatus.LOCKED_BY_ADMIN, Enums.UserStatus.valueOf("LOCKED_BY_ADMIN"));
    }

    @Test
    void testRoleValues() {
        Enums.Role[] roles = Enums.Role.values();
        assertEquals(2, roles.length);
        assertEquals(Enums.Role.USER, Enums.Role.valueOf("USER"));
        assertEquals(Enums.Role.ADMIN, Enums.Role.valueOf("ADMIN"));
    }

    @Test
    void testOneTimeTokenPurposeValues() {
        Enums.OneTimeTokenPurpose[] purposes = Enums.OneTimeTokenPurpose.values();
        assertEquals(2, purposes.length);
        assertEquals(Enums.OneTimeTokenPurpose.EMAIL_VERIFICATION, Enums.OneTimeTokenPurpose.valueOf("EMAIL_VERIFICATION"));
        assertEquals(Enums.OneTimeTokenPurpose.PASSWORD_RESET, Enums.OneTimeTokenPurpose.valueOf("PASSWORD_RESET"));
    }

    @Test
    void testSigningKeyStatusValues() {
        Enums.SigningKeyStatus[] statuses = Enums.SigningKeyStatus.values();
        assertEquals(2, statuses.length);
        assertEquals(Enums.SigningKeyStatus.ACTIVE, Enums.SigningKeyStatus.valueOf("ACTIVE"));
        assertEquals(Enums.SigningKeyStatus.RETIRED, Enums.SigningKeyStatus.valueOf("RETIRED"));
    }

    @Test
    void testAuditEventTypeValues() {
        assertNotNull(Enums.AuditEventType.valueOf("USER_REGISTERED"));
        assertNotNull(Enums.AuditEventType.valueOf("REGISTRATION_ATTEMPT_EXISTING_EMAIL"));
        assertNotNull(Enums.AuditEventType.valueOf("EMAIL_VERIFIED"));
        assertNotNull(Enums.AuditEventType.valueOf("LOGIN_SUCCEEDED"));
        assertNotNull(Enums.AuditEventType.valueOf("LOGIN_FAILED"));
        assertNotNull(Enums.AuditEventType.valueOf("ACCOUNT_LOCKED"));
        assertNotNull(Enums.AuditEventType.valueOf("MFA_CHALLENGE_ISSUED"));
        assertNotNull(Enums.AuditEventType.valueOf("MFA_VERIFIED"));
        assertNotNull(Enums.AuditEventType.valueOf("MFA_FAILED"));
        assertNotNull(Enums.AuditEventType.valueOf("MFA_ENABLED"));
        assertNotNull(Enums.AuditEventType.valueOf("MFA_DISABLED"));
        assertNotNull(Enums.AuditEventType.valueOf("PASSWORD_CHANGED"));
        assertNotNull(Enums.AuditEventType.valueOf("PASSWORD_RESET_REQUESTED"));
        assertNotNull(Enums.AuditEventType.valueOf("PASSWORD_RESET_COMPLETED"));
        assertNotNull(Enums.AuditEventType.valueOf("TOKEN_REFRESHED"));
        assertNotNull(Enums.AuditEventType.valueOf("REFRESH_REUSE_DETECTED"));
        assertNotNull(Enums.AuditEventType.valueOf("LOGOUT"));
        assertNotNull(Enums.AuditEventType.valueOf("LOGOUT_ALL"));
        assertNotNull(Enums.AuditEventType.valueOf("SESSION_REVOKED"));
        assertNotNull(Enums.AuditEventType.valueOf("ADMIN_LOCKED"));
        assertNotNull(Enums.AuditEventType.valueOf("ADMIN_UNLOCKED"));
    }

    @Test
    void testAuditOutcomeValues() {
        Enums.AuditOutcome[] outcomes = Enums.AuditOutcome.values();
        assertEquals(2, outcomes.length);
        assertEquals(Enums.AuditOutcome.SUCCESS, Enums.AuditOutcome.valueOf("SUCCESS"));
        assertEquals(Enums.AuditOutcome.FAILURE, Enums.AuditOutcome.valueOf("FAILURE"));
    }

    @Test
    void testOutboxTopicValuesAndTopicName() {
        assertEquals("auth.events.v1", Enums.OutboxTopic.AUTH_EVENTS.getTopicName());
        assertEquals("auth.notifications.v1", Enums.OutboxTopic.AUTH_NOTIFICATIONS.getTopicName());

        assertEquals(Enums.OutboxTopic.AUTH_EVENTS, Enums.OutboxTopic.valueOf("AUTH_EVENTS"));
        assertEquals(Enums.OutboxTopic.AUTH_NOTIFICATIONS, Enums.OutboxTopic.valueOf("AUTH_NOTIFICATIONS"));
    }
}
