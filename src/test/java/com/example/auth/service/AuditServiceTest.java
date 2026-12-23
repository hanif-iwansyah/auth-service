package com.example.auth.service;

import com.example.auth.domain.AuditEvent;
import com.example.auth.domain.Enums;
import com.example.auth.repository.AuditEventRepository;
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
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuditServiceTest {

    @Mock
    private AuditEventRepository auditEventRepository;

    private Clock clock;
    private AuditService auditService;

    private final Instant fixedInstant = Instant.parse("2026-01-01T12:00:00Z");

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));
        auditService = new AuditService(auditEventRepository, clock);
    }

    @Test
    void logSuccessWithAllParameters() {
        UUID userId = UUID.randomUUID();
        Enums.AuditEventType eventType = Enums.AuditEventType.LOGIN_SUCCEEDED;
        Enums.AuditOutcome outcome = Enums.AuditOutcome.SUCCESS;
        String ipAddress = "192.168.1.10";
        String userAgent = "Mozilla/5.0";
        String details = "Successful login for user";

        auditService.log(userId, eventType, outcome, ipAddress, userAgent, details);

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditEventRepository).save(captor.capture());

        AuditEvent savedEvent = captor.getValue();
        assertNotNull(savedEvent);
        assertEquals(userId, savedEvent.getUserId());
        assertEquals(eventType, savedEvent.getEventType());
        assertEquals(outcome, savedEvent.getOutcome());
        assertEquals(ipAddress, savedEvent.getIpAddress());
        assertEquals(userAgent, savedEvent.getUserAgent());
        assertEquals(details, savedEvent.getDetails());
        assertEquals(fixedInstant, savedEvent.getCreatedAt());
    }

    @Test
    void logSuccessWithNullUserIdAndOptionalFields() {
        Enums.AuditEventType eventType = Enums.AuditEventType.LOGIN_FAILED;
        Enums.AuditOutcome outcome = Enums.AuditOutcome.FAILURE;

        auditService.log(null, eventType, outcome, null, null, null);

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditEventRepository).save(captor.capture());

        AuditEvent savedEvent = captor.getValue();
        assertNotNull(savedEvent);
        assertNull(savedEvent.getUserId());
        assertEquals(eventType, savedEvent.getEventType());
        assertEquals(outcome, savedEvent.getOutcome());
        assertNull(savedEvent.getIpAddress());
        assertNull(savedEvent.getUserAgent());
        assertNull(savedEvent.getDetails());
        assertEquals(fixedInstant, savedEvent.getCreatedAt());
    }
}
