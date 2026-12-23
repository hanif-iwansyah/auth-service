package com.example.auth.service;

import com.example.auth.domain.Enums;
import com.example.auth.domain.RefreshToken;
import com.example.auth.domain.User;
import com.example.auth.dto.Dtos;
import com.example.auth.exception.ApiException;
import com.example.auth.repository.RefreshTokenRepository;
import com.example.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class SessionServiceTest {

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @Mock
    private UserRepository userRepository;

    @Mock
    private RefreshTokenService refreshTokenService;

    @Mock
    private AuditService auditService;

    private Clock clock;
    private SessionService sessionService;

    private final Instant fixedInstant = Instant.parse("2026-01-01T12:00:00Z");

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));
        sessionService = new SessionService(
                refreshTokenRepository,
                userRepository,
                refreshTokenService,
                auditService,
                clock
        );
    }

    @Test
    void getUserSessionsReturnsGroupedAndActiveSessionsSortedOrMapped() {
        UUID userId = UUID.randomUUID();
        UUID familyId1 = UUID.randomUUID();
        UUID familyId2 = UUID.randomUUID();
        UUID currentFamilyId = familyId1;

        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        // Token in family 1 (current)
        RefreshToken token1 = new RefreshToken(
                UUID.randomUUID(), user, familyId1, "hash1", "Chrome", "127.0.0.1", "Agent",
                fixedInstant.minusSeconds(7200), fixedInstant.minusSeconds(100), fixedInstant.plusSeconds(3600)
        );

        // Token in family 2 (not current, multiple tokens in family, latest selected by lastUsedAt)
        RefreshToken token2Old = new RefreshToken(
                UUID.randomUUID(), user, familyId2, "hash2_old", "Firefox", "192.168.1.1", "Agent",
                fixedInstant.minusSeconds(10000), fixedInstant.minusSeconds(5000), fixedInstant.plusSeconds(3600)
        );
        RefreshToken token2New = new RefreshToken(
                UUID.randomUUID(), user, familyId2, "hash2_new", "Firefox", "192.168.1.1", "Agent",
                fixedInstant.minusSeconds(10000), fixedInstant.minusSeconds(200), fixedInstant.plusSeconds(3600)
        );

        // Expired token (should be filtered out)
        RefreshToken tokenExpired = new RefreshToken(
                UUID.randomUUID(), user, UUID.randomUUID(), "hash_exp", "Safari", "10.0.0.1", "Agent",
                fixedInstant.minusSeconds(10000), fixedInstant.minusSeconds(10000), fixedInstant.minusSeconds(10)
        );

        when(refreshTokenRepository.findByUserIdAndRevokedAtIsNull(userId))
                .thenReturn(List.of(token1, token2Old, token2New, tokenExpired));

        List<Dtos.SessionDto> sessions = sessionService.getUserSessions(userId, currentFamilyId);

        assertNotNull(sessions);
        assertEquals(2, sessions.size());

        Dtos.SessionDto session1 = sessions.stream().filter(s -> s.sessionId().equals(familyId1)).findFirst().orElseThrow();
        assertEquals("Chrome", session1.deviceName());
        assertEquals("127.0.0.1", session1.ipAddress());
        assertEquals(token1.getCreatedAt(), session1.createdAt());
        assertEquals(token1.getLastUsedAt(), session1.lastUsedAt());
        assertTrue(session1.current());

        Dtos.SessionDto session2 = sessions.stream().filter(s -> s.sessionId().equals(familyId2)).findFirst().orElseThrow();
        assertEquals("Firefox", session2.deviceName());
        assertEquals("192.168.1.1", session2.ipAddress());
        assertEquals(token2New.getLastUsedAt(), session2.lastUsedAt()); // latest token used
        assertFalse(session2.current());

        verify(refreshTokenRepository).findByUserIdAndRevokedAtIsNull(userId);
    }

    @Test
    void getUserSessionsReturnsEmptyWhenNoActiveTokens() {
        UUID userId = UUID.randomUUID();
        when(refreshTokenRepository.findByUserIdAndRevokedAtIsNull(userId)).thenReturn(Collections.emptyList());

        List<Dtos.SessionDto> sessions = sessionService.getUserSessions(userId, UUID.randomUUID());

        assertNotNull(sessions);
        assertTrue(sessions.isEmpty());
        verify(refreshTokenRepository).findByUserIdAndRevokedAtIsNull(userId);
    }

    @Test
    void revokeSessionSuccess() {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        RefreshToken token = new RefreshToken(
                UUID.randomUUID(), user, sessionId, "hash", "Chrome", "127.0.0.1", "Agent",
                fixedInstant, fixedInstant, fixedInstant.plusSeconds(3600)
        );

        when(refreshTokenRepository.findByFamilyId(sessionId)).thenReturn(List.of(token));

        sessionService.revokeSession(userId, sessionId, "127.0.0.1", "Mozilla/5.0");

        verify(refreshTokenRepository).findByFamilyId(sessionId);
        verify(refreshTokenService).revokeFamily(sessionId);

        ArgumentCaptor<AuditService.BaseEventPayload> payloadCaptor = ArgumentCaptor.forClass(AuditService.BaseEventPayload.class);
        verify(auditService).recordEvent(
                eq(userId),
                eq(Enums.AuditEventType.SESSION_REVOKED),
                eq(Enums.AuditOutcome.SUCCESS),
                eq("127.0.0.1"),
                eq("Mozilla/5.0"),
                eq("Session revoked: " + sessionId),
                eq(Enums.OutboxTopic.AUTH_EVENTS),
                payloadCaptor.capture()
        );

        AuditService.BaseEventPayload payload = payloadCaptor.getValue();
        assertEquals("SESSION_REVOKED", payload.type());
        assertEquals(userId, payload.userId());
        assertEquals(fixedInstant, payload.occurredAt());
    }

    @Test
    void revokeSessionNotFoundWhenFamilyTokensEmptyThrowsException() {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();

        when(refreshTokenRepository.findByFamilyId(sessionId)).thenReturn(Collections.emptyList());

        ApiException ex = assertThrows(ApiException.class, () ->
                sessionService.revokeSession(userId, sessionId, "127.0.0.1", "Agent")
        );

        assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
        assertEquals("SESSION_NOT_FOUND", ex.getCode());
        assertEquals("Session not found", ex.getMessage());
        verify(refreshTokenRepository).findByFamilyId(sessionId);
        verifyNoInteractions(refreshTokenService);
        verifyNoInteractions(auditService);
    }

    @Test
    void revokeSessionNotFoundWhenBelongsToDifferentUserThrowsException() {
        UUID userId = UUID.randomUUID();
        UUID otherUserId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        User otherUser = new User(otherUserId, "other@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        RefreshToken token = new RefreshToken(
                UUID.randomUUID(), otherUser, sessionId, "hash", "Chrome", "127.0.0.1", "Agent",
                fixedInstant, fixedInstant, fixedInstant.plusSeconds(3600)
        );

        when(refreshTokenRepository.findByFamilyId(sessionId)).thenReturn(List.of(token));

        ApiException ex = assertThrows(ApiException.class, () ->
                sessionService.revokeSession(userId, sessionId, "127.0.0.1", "Agent")
        );

        assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
        assertEquals("SESSION_NOT_FOUND", ex.getCode());
        assertEquals("Session not found", ex.getMessage());
        verify(refreshTokenRepository).findByFamilyId(sessionId);
        verifyNoInteractions(refreshTokenService);
        verifyNoInteractions(auditService);
    }
}
