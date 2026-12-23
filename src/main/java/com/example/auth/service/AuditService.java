package com.example.auth.service;

import com.example.auth.domain.AuditEvent;
import com.example.auth.domain.Enums;
import com.example.auth.repository.AuditEventRepository;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

@Service
public class AuditService {

    private final AuditEventRepository auditEventRepository;
    private final Clock clock;

    public AuditService(AuditEventRepository auditEventRepository, Clock clock) {
        this.auditEventRepository = auditEventRepository;
        this.clock = clock;
    }

    @Transactional
    public void log(UUID userId, Enums.AuditEventType eventType, Enums.AuditOutcome outcome,
                    String ipAddress, String userAgent, String details) {
        Instant now = Instant.now(clock);
        AuditEvent event = new AuditEvent(
                userId,
                eventType,
                outcome,
                ipAddress,
                userAgent,
                details,
                now
        );
        auditEventRepository.save(event);
    }
}
