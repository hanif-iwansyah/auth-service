package com.example.auth.repository;

import com.example.auth.domain.MfaRecoveryCode;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface MfaRecoveryCodeRepository extends JpaRepository<MfaRecoveryCode, UUID> {

    List<MfaRecoveryCode> findByUserId(UUID userId);

    List<MfaRecoveryCode> findByUserIdAndUsedAtIsNull(UUID userId);

    Optional<MfaRecoveryCode> findByUserIdAndCodeHash(UUID userId, String codeHash);

    void deleteAllByUserId(UUID userId);
}
