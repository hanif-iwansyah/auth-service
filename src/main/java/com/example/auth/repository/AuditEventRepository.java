package com.example.auth.repository;

import com.example.auth.domain.AuditEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import
 org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Repository
public interface AuditEventRepository extends JpaRepository<AuditEvent, Long> {

    List<AuditEvent> findByUserIdAndCreatedAtAfter(UUID userId, Instant createdAt);

    void deleteAllByCreatedAtBefore(Instant now);
}
