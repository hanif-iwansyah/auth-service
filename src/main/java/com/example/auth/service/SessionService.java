package com.example.auth.service;

import com.example.auth.domain.Enums;
import com.example.auth.domain.RefreshToken;
import com.example.auth.domain.User;
import com.example.auth.dto.Dtos;
import com.example.auth.exception.ApiException;
import com.example.auth.repository.RefreshTokenRepository;
import com.example.auth.repository.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class SessionService {

    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository;
    private final RefreshTokenService refreshTokenService;
    private final AuditService auditService;
    private final Clock clock;

    public SessionService(RefreshTokenRepository refreshTokenRepository,
                          UserRepository userRepository,
                          RefreshTokenService refreshTokenService,
                          AuditService auditService,
                          Clock clock) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.userRepository = userRepository;
        this.refreshTokenService = refreshTokenService;
        this.auditService = auditService;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<Dtos.SessionDto> getUserSessions(UUID userId, UUID currentFamilyId) {
        List<RefreshToken> activeTokens = refreshTokenRepository.findByUserIdAndRevokedAtIsNull(userId);
        Instant now = Instant.now(clock);

        Map<UUID, List<RefreshToken>> familyMap = activeTokens.stream()
                .filter(t -> t.getExpiresAt().isAfter(now))
                .collect(Collectors.groupingBy(RefreshToken::getFamilyId));

        List<Dtos.SessionDto> sessions = new ArrayList<>();

        for (Map.Entry<UUID, List<RefreshToken>> entry : familyMap.entrySet()) {
            UUID familyId = entry.getKey();
            List<RefreshToken> tokens = entry.getValue();

            RefreshToken latestToken = tokens.stream()
                    .max(Comparator.comparing(RefreshToken::getLastUsedAt))
                    .orElse(tokens.get(0));

            boolean current = familyId.equals(currentFamilyId);

            sessions.add(new Dtos.SessionDto(
                    familyId,
                    latestToken.getDeviceName(),
                    latestToken.getIpAddress(),
                    latestToken.getCreatedAt(),
                    latestToken.getLastUsedAt(),
                    current
            ));
        }

        return sessions;
    }

    @Transactional
    public void revokeSession(UUID userId, UUID sessionId, String ipAddress, String userAgent) {
        List<RefreshToken> familyTokens = refreshTokenRepository.findByFamilyId(sessionId);
        if (familyTokens.isEmpty()) {
            throw new ApiException(HttpStatus.NOT_FOUND, "SESSION_NOT_FOUND", "Session not found");
        }

        boolean belongsToUser = familyTokens.stream().anyMatch(t -> t.getUser().getId().equals(userId));
        if (!belongsToUser) {
            throw new ApiException(HttpStatus.NOT_FOUND, "SESSION_NOT_FOUND", "Session not found");
        }

        refreshTokenService.revokeFamily(sessionId);

        auditService.recordEvent(
                userId,
                Enums.AuditEventType.SESSION_REVOKED,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "Session revoked: " + sessionId,
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("SESSION_REVOKED", userId, Instant.now(clock))
        );
    }
}
