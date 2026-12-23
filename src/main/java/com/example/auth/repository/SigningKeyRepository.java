package com.example.auth.repository;

import com.example.auth.domain.Enums;
import com.example.auth.domain.SigningKey;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Repository
public interface SigningKeyRepository extends JpaRepository<SigningKey, String> {

    Optional<SigningKey> findByStatus(Enums.SigningKeyStatus status);

    List<SigningKey> findByStatusOrRetiredAtAfter(Enums.SigningKeyStatus status, Instant retiredAt);

    void deleteAllByRetiredAtBefore
(Instant now);
}
