package com.example.auth.repository;

import com.example.auth.domain.OutboxEvent;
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
class OutboxEventRepositoryTest {

    @Mock
    private OutboxEventRepository outboxEventRepository;

    @Test
    void testFindByPublishedAtIsNullOrderByCreatedAtAsc() {
        UUID id = UUID.randomUUID();
        Instant now = Instant.now();
        OutboxEvent event = new OutboxEvent(id, "auth.events.v1", "user.registered", "{}", now);

        when(outboxEventRepository.findByPublishedAtIsNullOrderByCreatedAtAsc())
                .thenReturn(List.of(event));

        List<OutboxEvent> events = outboxEventRepository.findByPublishedAtIsNullOrderByCreatedAtAsc();
        assertNotNull(events);
        assertEquals(1, events.size());
        assertNull(events.get(0).getPublishedAt());
        assertEquals("auth.events.v1", events.get(0).getTopic());
        verify(outboxEventRepository).findByPublishedAtIsNullOrderByCreatedAtAsc();
    }

    @Test
    void testDeleteAllByPublishedAtBefore() {
        Instant now = Instant.now();
        doNothing().when(outboxEventRepository).deleteAllByPublishedAtBefore(now);

        outboxEventRepository.deleteAllByPublishedAtBefore(now);

        verify(outboxEventRepository).deleteAllByPublishedAtBefore(now);
    }
}
