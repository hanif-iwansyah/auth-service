package com.example.auth.repository;

import com.example.auth.domain.Enums;
import com.example.auth.domain.OneTimeToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface OneTimeTokenRepository extends JpaRepository<OneTimeToken, UUID> {

    Optional<OneTimeToken> findByTokenHash(String tokenHash);

    List<OneTimeToken> findByUserIdAndPurposeAndUsedAtIsNull(UUID userId, Enums.OneTimeTokenPurpose purpose);

    void deleteAllByExpiresAtBefore(Instant now);
}
