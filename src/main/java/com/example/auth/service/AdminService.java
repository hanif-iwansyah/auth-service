package com.example.auth.service;

import com.example.auth.domain.Enums;
import com.example.auth.domain.RefreshToken;
import com.example.auth.domain.User;
import com.example.auth.exception.ApiException;
import com.example.auth.infra.RedisService;
import com.example.auth.repository.RefreshTokenRepository;
import com.example.auth.repository.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
public class AdminService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RefreshTokenService refreshTokenService;
    private final RedisService redisService;
    private final AuditService auditService;
    private final Clock clock;

    public AdminService(UserRepository userRepository,
                        RefreshTokenRepository refreshTokenRepository,
                        RefreshTokenService refreshTokenService,
                        RedisService redisService,
                        AuditService auditService,
                        Clock clock) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.refreshTokenService = refreshTokenService;
        this.redisService = redisService;
        this.auditService = auditService;
        this.clock = clock;
    }

    @Transactional
    public void lockUser(UUID adminUserId, UUID targetUserId, String ipAddress, String userAgent) {
        if (adminUserId != null && adminUserId.equals(targetUserId)) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "CANNOT_LOCK_SELF",
                    "Admins cannot lock their own accounts."
            );
        }

        User targetUser = userRepository.findById(targetUserId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found"));

        targetUser.setStatus(Enums.UserStatus.LOCKED_BY_ADMIN);
        targetUser.setFailedAttempts(0);
        targetUser.setLockLevel(0);
        targetUser.setLockedUntil(null);
        userRepository.save(targetUser);

        List<RefreshToken> activeTokens = refreshTokenRepository.findByUserIdAndRevokedAtIsNull(targetUserId);
        for (RefreshToken token : activeTokens) {
            refreshTokenService.revokeFamily(token.getFamilyId());
        }

        Instant now = Instant.now(clock);
        redisService.set("uvt:" + targetUserId, String.valueOf(now.getEpochSecond()), Duration.ofDays(30));

        auditService.recordEvent(
                targetUserId,
                Enums.AuditEventType.ADMIN_LOCKED,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "User locked by admin",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("ADMIN_LOCKED", targetUserId, now)
        );
    }

    @Transactional
    public void unlockUser(UUID adminUserId, UUID targetUserId, String ipAddress, String userAgent) {
        User targetUser = userRepository.findById(targetUserId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found"));

        targetUser.setStatus(Enums.UserStatus.ACTIVE);
        targetUser.setFailedAttempts(0);
        targetUser.setLockLevel(0);
        targetUser.setLockedUntil(null);
        userRepository.save(targetUser);

        Instant now = Instant.now(clock);

        auditService.recordEvent(
                targetUserId,
                Enums.AuditEventType.ADMIN_UNLOCKED,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "User unlocked by admin",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("ADMIN_UNLOCKED", targetUserId, now)
        );
    }
}
