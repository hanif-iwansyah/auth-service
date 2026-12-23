package com.example.auth.infra;

import com.example.auth.domain.OutboxEvent;
import com.example.auth.repository.OutboxEventRepository;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;

@Component
public class OutboxPublisher {

    private final OutboxEventRepository outboxEventRepository;
    private final KafkaProducerService kafkaProducerService;

    public OutboxPublisher(OutboxEventRepository outboxEventRepository,
                           KafkaProducerService kafkaProducerService) {
        this.outboxEventRepository = outboxEventRepository;
        this.kafkaProducerService = kafkaProducerService;
    }

    @Scheduled(fixedDelay = 1000)
    @Transactional
    public void publishEvents() {
        List<OutboxEvent> unpublishedEvents = outboxEventRepository.findByPublishedAtIsNullOrderByCreatedAtAsc();
        if (unpublishedEvents.isEmpty()) {
            return;
        }

        int batchSize = Math.min(unpublishedEvents.size(), 100);
        List<OutboxEvent> batch = unpublishedEvents.subList(0, batchSize);

        for (OutboxEvent event : batch) {
            kafkaProducerService.send(event.getTopic(), event.getEventKey(), event.getPayload());
            event.setPublishedAt(Instant.now());
            outboxEventRepository.save(event);
        }
    }
}
