package com.example.auth.service;

import com.example.auth.domain.AuditEvent;
import com.example.auth.domain.Enums;
import com.example.auth.domain.OutboxEvent;
import com.example.auth.repository.AuditEventRepository;
import com.example.auth.repository.OutboxEventRepository;
import tools.jackson.databind.json.JsonMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuditServiceTest {

    @Mock
    private AuditEventRepository auditEventRepository;

    @Mock
    private OutboxEventRepository outboxEventRepository;

    @Mock
    private JsonMapper jsonMapper;

    private Clock clock;
    private AuditService auditService;

    private final Instant fixedInstant = Instant.parse("2026-01-01T12:00:00Z");

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));
        auditService = new AuditService(
                auditEventRepository,
                outboxEventRepository,
                jsonMapper,
                clock
        );
    }

    @Test
    void recordEventSuccessWithoutOutbox() {
        UUID userId = UUID.randomUUID();

        auditService.recordEvent(
                userId,
                Enums.AuditEventType.LOGIN_SUCCEEDED,
                Enums.AuditOutcome.SUCCESS,
                "127.0.0.1",
                "Mozilla/5.0",
                "Success details",
                null,
                null
        );

        ArgumentCaptor<AuditEvent> auditCaptor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditEventRepository).save(auditCaptor.capture());
        verifyNoInteractions(outboxEventRepository);
        verifyNoInteractions(jsonMapper);

        AuditEvent savedAudit = auditCaptor.getValue();
        assertEquals(userId, savedAudit.getUserId());
        assertEquals(Enums.AuditEventType.LOGIN_SUCCEEDED, savedAudit.getEventType());
        assertEquals(Enums.AuditOutcome.SUCCESS, savedAudit.getOutcome());
        assertEquals("127.0.0.1", savedAudit.getIpAddress());
        assertEquals("Mozilla/5.0", savedAudit.getUserAgent());
        assertEquals("Success details", savedAudit.getDetails());
        assertEquals(fixedInstant, savedAudit.getCreatedAt());
    }

    @Test
    void recordEventSuccessWithOutboxAndNonNullUserId() throws Exception {
        UUID userId = UUID.randomUUID();
        Object payload = new AuditService.BaseEventPayload("USER_REGISTERED", userId, fixedInstant);

        when(jsonMapper.writeValueAsString(payload)).thenReturn("{\"type\":\"USER_REGISTERED\"}");

        auditService.recordEvent(
                userId,
                Enums.AuditEventType.USER_REGISTERED,
                Enums.AuditOutcome.SUCCESS,
                "192.168.1.1",
                "TestAgent",
                "Registered",
                Enums.OutboxTopic.AUTH_EVENTS,
                payload
        );

        verify(auditEventRepository).save(any(AuditEvent.class));

        ArgumentCaptor<OutboxEvent> outboxCaptor = ArgumentCaptor.forClass(OutboxEvent.class);
        verify(outboxEventRepository).save(outboxCaptor.capture());

        OutboxEvent savedOutbox = outboxCaptor.getValue();
        assertNotNull(savedOutbox.getId());
        assertEquals("auth.events.v1", savedOutbox.getTopic());
        assertEquals(userId.toString(), savedOutbox.getEventKey());
        assertEquals("{\"type\":\"USER_REGISTERED\"}", savedOutbox.getPayload());
        assertEquals(fixedInstant, savedOutbox.getCreatedAt());
        assertNull(savedOutbox.getPublishedAt());
    }

    @Test
    void recordEventSuccessWithOutboxAndNullUserIdUsesSystemKey() throws Exception {
        Object payload = new AuditService.NotificationPayload("PASSWORD_RESET", null, "test@example.com", "token123", fixedInstant);

        when(jsonMapper.writeValueAsString(payload)).thenReturn("{\"type\":\"PASSWORD_RESET\"}");

        auditService.recordEvent(
                null,
                Enums.AuditEventType.PASSWORD_RESET_REQUESTED,
                Enums.AuditOutcome.SUCCESS,
                "10.0.0.1",
                "Agent",
                "Password reset requested",
                Enums.OutboxTopic.AUTH_NOTIFICATIONS,
                payload
        );

        verify(auditEventRepository).save(any(AuditEvent.class));

        ArgumentCaptor<OutboxEvent> outboxCaptor = ArgumentCaptor.forClass(OutboxEvent.class);
        verify(outboxEventRepository).save(outboxCaptor.capture());

        OutboxEvent savedOutbox = outboxCaptor.getValue();
        assertNotNull(savedOutbox.getId());
        assertEquals("auth.notifications.v1", savedOutbox.getTopic());
        assertEquals("system", savedOutbox.getEventKey());
        assertEquals("{\"type\":\"PASSWORD_RESET\"}", savedOutbox.getPayload());
        assertEquals(fixedInstant, savedOutbox.getCreatedAt());
    }

    @Test
    void recordEventSerializationFailureThrowsRuntimeException() throws Exception {
        Object payload = new Object();
        when(jsonMapper.writeValueAsString(payload)).thenThrow(new RuntimeException("JSON serialization error"));

        RuntimeException ex = assertThrows(RuntimeException.class, () ->
                auditService.recordEvent(
                        UUID.randomUUID(),
                        Enums.AuditEventType.USER_REGISTERED,
                        Enums.AuditOutcome.FAILURE,
                        "127.0.0.1",
                        "Agent",
                        "Failed",
                        Enums.OutboxTopic.AUTH_EVENTS,
                        payload
                )
        );

        assertEquals("Failed to serialize outbox event payload", ex.getMessage());
        assertNotNull(ex.getCause());
        verify(auditEventRepository).save(any(AuditEvent.class));
        verify(outboxEventRepository, never()).save(any(OutboxEvent.class));
    }

    @Test
    void testBaseEventPayloadConstructorsAndGetters() {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        
        var payload1 = new AuditService.BaseEventPayload("id-123", "LOGIN", now, userId);
        assertEquals("id-123", payload1.eventId());
        assertEquals("LOGIN", payload1.type());
        assertEquals(now, payload1.occurredAt());
        assertEquals(userId, payload1.userId());

        var payload2 = new AuditService.BaseEventPayload("LOGIN", userId, now);
        assertNotNull(payload2.eventId());
        assertEquals("LOGIN", payload2.type());
        assertEquals(now, payload2.occurredAt());
        assertEquals(userId, payload2.userId());
    }

    @Test
    void testNotificationPayloadConstructorsAndGetters() {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();

        var payload1 = new AuditService.NotificationPayload("id-456", "NOTIFY", now, userId, "user@example.com", "tok");
        assertEquals("id-456", payload1.eventId());
        assertEquals("NOTIFY", payload1.type());
        assertEquals(now, payload1.occurredAt());
        assertEquals(userId, payload1.userId());
        assertEquals("user@example.com", payload1.email());
        assertEquals("tok", payload1.token());

        var payload2 = new AuditService.NotificationPayload("NOTIFY", userId, "user@example.com", "tok", now);
        assertNotNull(payload2.eventId());
        assertEquals("NOTIFY", payload2.type());
        assertEquals(now, payload2.occurredAt());
        assertEquals(userId, payload2.userId());
        assertEquals("user@example.com", payload2.email());
        assertEquals("tok", payload2.token());
    }
}
