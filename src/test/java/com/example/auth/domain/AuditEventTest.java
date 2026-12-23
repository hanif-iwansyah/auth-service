package com.example.auth.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class AuditEventTest {

    @Test
    void testAuditEventParameterizedConstructorAndGetters() {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();

        AuditEvent event = new AuditEvent(
                userId,
                Enums.AuditEventType.LOGIN_SUCCEEDED,
                Enums.AuditOutcome.SUCCESS,
                "127.0.0.1",
                "Mozilla/5.0",
                "Successful login details",
                now
        );

        assertNull(event.getId());
        assertEquals(userId, event.getUserId());
        assertEquals(Enums.AuditEventType.LOGIN_SUCCEEDED, event.getEventType());
        assertEquals(Enums.AuditOutcome.SUCCESS, event.getOutcome());
        assertEquals("127.0.0.1", event.getIpAddress());
        assertEquals("Mozilla/5.0", event.getUserAgent());
        assertEquals("Successful login details", event.getDetails());
        assertEquals(now, event.getCreatedAt());
    }

    @Test
    void testAuditEventSettersAndMutations() {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();

        AuditEvent event = new AuditEvent();
        event.setId(100L);
        event.setUserId(userId);
        event.setEventType(Enums.AuditEventType.LOGIN_FAILED);
        event.setOutcome(Enums.AuditOutcome.FAILURE);
        event.setIpAddress("192.168.1.50");
        event.setUserAgent("TestAgent");
        event.setDetails("Failed login details");
        event.setCreatedAt(now);

        assertEquals(100L, event.getId());
        assertEquals(userId, event.getUserId());
        assertEquals(Enums.AuditEventType.LOGIN_FAILED, event.getEventType());
        assertEquals(Enums.AuditOutcome.FAILURE, event.getOutcome());
        assertEquals("192.168.1.50", event.getIpAddress());
        assertEquals("TestAgent", event.getUserAgent());
        assertEquals("Failed login details", event.getDetails());
        assertEquals(now, event.getCreatedAt());
    }
}
