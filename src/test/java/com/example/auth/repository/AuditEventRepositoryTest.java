package com.example.auth.repository;

import com.example.auth.domain.AuditEvent;
import com.example.auth.domain.Enums;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuditEventRepositoryTest {

    @Mock
    private AuditEventRepository auditEventRepository;

    @Test
    void testFindByUserIdAndCreatedAtAfter() {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        Instant threshold = now.minusSeconds(3600);

        AuditEvent event = new AuditEvent(
                userId,
                Enums.AuditEventType.LOGIN_SUCCEEDED,
                Enums.AuditOutcome.SUCCESS,
                "127.0.0.1",
                "Mozilla/5.0",
                "Details",
                now
        );

        when(auditEventRepository.findByUserIdAndCreatedAtAfter(userId, threshold))
                .thenReturn(List.of(event));

        List<AuditEvent> events = auditEventRepository.findByUserIdAndCreatedAtAfter(userId, threshold);
        assertNotNull(events);
        assertEquals(1, events.size());
        assertEquals(userId, events.get(0).getUserId());
        assertEquals(Enums.AuditEventType.LOGIN_SUCCEEDED, events.get(0).getEventType());
        verify(auditEventRepository).findByUserIdAndCreatedAtAfter(userId, threshold);
    }

    @Test
    void testDeleteAllByCreatedAtBefore() {
        Instant now = Instant.now();
        doNothing().when(auditEventRepository).deleteAllByCreatedAtBefore(now);

        auditEventRepository.deleteAllByCreatedAtBefore(now);

        verify(auditEventRepository).deleteAllByCreatedAtBefore(now);
    }
}
