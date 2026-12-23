package com.example.auth.infra;

import com.example.auth.domain.OutboxEvent;
import com.example.auth.repository.OutboxEventRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class OutboxPublisherTest {

    @Mock
    private OutboxEventRepository outboxEventRepository;

    @Mock
    private KafkaProducerService kafkaProducerService;

    private OutboxPublisher outboxPublisher;

    @BeforeEach
    void setUp() {
        outboxPublisher = new OutboxPublisher(outboxEventRepository, kafkaProducerService);
    }

    @Test
    void publishEventsWhenEmpty() {
        when(outboxEventRepository.findByPublishedAtIsNullOrderByCreatedAtAsc()).thenReturn(Collections.emptyList());

        outboxPublisher.publishEvents();

        verify(outboxEventRepository).findByPublishedAtIsNullOrderByCreatedAtAsc();
        verifyNoInteractions(kafkaProducerService);
        verify(outboxEventRepository, never()).save(any());
    }

    @Test
    void publishEventsSuccessSingleEvent() {
        UUID id = UUID.randomUUID();
        Instant createdAt = Instant.now().minusSeconds(10);
        OutboxEvent event = new OutboxEvent(id, "auth.events.v1", "key1", "payload1", createdAt);

        when(outboxEventRepository.findByPublishedAtIsNullOrderByCreatedAtAsc()).thenReturn(List.of(event));

        outboxPublisher.publishEvents();

        verify(outboxEventRepository).findByPublishedAtIsNullOrderByCreatedAtAsc();
        verify(kafkaProducerService).send("auth.events.v1", "key1", "payload1");

        ArgumentCaptor<OutboxEvent> captor = ArgumentCaptor.forClass(OutboxEvent.class);
        verify(outboxEventRepository).save(captor.capture());

        OutboxEvent saved = captor.getValue();
        assertEquals(id, saved.getId());
        assertNotNull(saved.getPublishedAt());
    }

    @Test
    void publishEventsRespectsBatchSizeLimit() {
        // Create 150 events
        List<OutboxEvent> events = IntStream.range(0, 150)
                .mapToObj(i -> new OutboxEvent(
                        UUID.randomUUID(),
                        "auth.events.v1",
                        "key" + i,
                        "payload" + i,
                        Instant.now().minusSeconds(200 - i)
                ))
                .collect(Collectors.toList());

        when(outboxEventRepository.findByPublishedAtIsNullOrderByCreatedAtAsc()).thenReturn(events);

        outboxPublisher.publishEvents();

        verify(outboxEventRepository).findByPublishedAtIsNullOrderByCreatedAtAsc();
        // Should only send first 100 events due to Math.min(unpublishedEvents.size(), 100)
        verify(kafkaProducerService, times(100)).send(anyString(), anyString(), anyString());
        verify(outboxEventRepository, times(100)).save(any(OutboxEvent.class));
    }
}
