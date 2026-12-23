package com.example.auth.service;

import com.example.auth.domain.AuditEvent;
import com.example.auth.domain.Enums;
import com.example.auth.domain.OutboxEvent;
import com.example.auth.repository.AuditEventRepository;
import com.example.auth.repository.OutboxEventRepository;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction
.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

@Service
public class AuditService {

    private final AuditEventRepository auditEventRepository;
    private final OutboxEventRepository outboxEventRepository;
    private final JsonMapper jsonMapper;
    private final Clock clock;

    public AuditService(AuditEventRepository auditEventRepository,
                        OutboxEventRepository outboxEventRepository,
                        JsonMapper jsonMapper,
                        Clock clock) {
        this.auditEventRepository = auditEventRepository;
        this.outboxEventRepository = outboxEventRepository;
        this.jsonMapper = jsonMapper;
        this.clock = clock;
    }

    @Transactional
    public void recordEvent(UUID userId,
                            Enums.AuditEventType eventType,
                            Enums.AuditOutcome outcome,
                            String ipAddress,
                            String userAgent,
                            String details,
                            Enums.OutboxTopic outboxTopic,
                            Object eventPayload) {
        Instant now = Instant.now(clock);

        AuditEvent auditEvent = new AuditEvent(
                userId,
                eventType,
                outcome,
                ipAddress,
                userAgent,
                details,
                now
        );
        auditEventRepository.save(auditEvent);

        if (outboxTopic != null && eventPayload != null) {
            try {
                String payloadJson = jsonMapper.writeValueAsString(eventPayload);
                UUID outboxId = UUID.randomUUID();
                String eventKey = userId != null ? userId.toString() : "system";

                OutboxEvent outboxEvent = new OutboxEvent(
                        outboxId,
                        outboxTopic.getTopicName(),
                        eventKey,
                        payloadJson,
                        now
                );
                outboxEventRepository.save(outboxEvent);
            } catch (Exception e) {
                throw new RuntimeException("Failed to serialize outbox event payload", e);
            }
        }
    }

    public record BaseEventPayload(
            String eventId,
            String type,
            Instant occurredAt,
            UUID userId
    ) {
        public BaseEventPayload(String type, UUID userId, Instant occurredAt) {
            this(UUID.randomUUID().toString(), type, occurredAt, userId);
        }
    }

    public record NotificationPayload(
            String eventId,
            String type,
            Instant occurredAt,
            UUID userId,
            String email,
            String token
    ) {
        public NotificationPayload(String type, UUID userId, String email, String token, Instant occurredAt) {
            this(UUID.randomUUID().toString(), type, occurredAt, userId, email, token);
        }
    }
}
