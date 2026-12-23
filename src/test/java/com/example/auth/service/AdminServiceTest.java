package com.example.auth.service;

import com.example.auth.domain.Enums;
import com.example.auth.domain.RefreshToken;
import com.example.auth.domain.User;
import com.example.auth.exception.ApiException;
import com.example.auth.infra.RedisService;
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
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AdminServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @Mock
    private RefreshTokenService refreshTokenService;

    @Mock
    private RedisService redisService;

    @Mock
    private AuditService auditService;

    private Clock clock;
    private AdminService adminService;

    private final Instant fixedInstant = Instant.parse("2026-01-01T12:00:00Z");

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));
        adminService = new AdminService(
                userRepository,
                refreshTokenRepository,
                refreshTokenService,
                redisService,
                auditService,
                clock
        );
    }

    @Test
    void lockUserSelfThrowsConflictException() {
        UUID adminUserId = UUID.randomUUID();

        ApiException ex = assertThrows(ApiException.class, () ->
                adminService.lockUser(adminUserId, adminUserId, "127.0.0.1", "Agent")
        );

        assertEquals(HttpStatus.CONFLICT, ex.getStatus());
        assertEquals("CANNOT_LOCK_SELF", ex.getCode());
        assertEquals("Admins cannot lock their own accounts.", ex.getMessage());

        verifyNoInteractions(userRepository);
        verifyNoInteractions(refreshTokenRepository);
        verifyNoInteractions(redisService);
        verifyNoInteractions(auditService);
    }

    @Test
    void lockUserNotFoundThrowsNotFoundException() {
        UUID adminUserId = UUID.randomUUID();
        UUID targetUserId = UUID.randomUUID();

        when(userRepository.findById(targetUserId)).thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () ->
                adminService.lockUser(adminUserId, targetUserId, "127.0.0.1", "Agent")
        );

        assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
        assertEquals("USER_NOT_FOUND", ex.getCode());
        assertEquals("User not found", ex.getMessage());

        verify(userRepository).findById(targetUserId);
        verifyNoInteractions(refreshTokenRepository);
        verifyNoInteractions(redisService);
        verifyNoInteractions(auditService);
    }

    @Test
    void lockUserSuccess() {
        UUID adminUserId = UUID.randomUUID();
        UUID targetUserId = UUID.randomUUID();
        UUID familyId1 = UUID.randomUUID();
        UUID familyId2 = UUID.randomUUID();

        User targetUser = new User(
                targetUserId, "target@example.com", "hash", "Target",
                Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant
        );
        targetUser.setFailedAttempts(3);
        targetUser.setLockLevel(1);
        targetUser.setLockedUntil(fixedInstant.plusSeconds(300));

        RefreshToken token1 = new RefreshToken(
                UUID.randomUUID(), targetUser, familyId1, "hash1", "Dev1", "127.0.0.1", "Agent",
                fixedInstant, fixedInstant, fixedInstant.plusSeconds(3600)
        );
        RefreshToken token2 = new RefreshToken(
                UUID.randomUUID(), targetUser, familyId2, "hash2", "Dev2", "127.0.0.1", "Agent",
                fixedInstant, fixedInstant, fixedInstant.plusSeconds(3600)
        );

        when(userRepository.findById(targetUserId)).thenReturn(Optional.of(targetUser));
        when(refreshTokenRepository.findByUserIdAndRevokedAtIsNull(targetUserId)).thenReturn(List.of(token1, token2));

        adminService.lockUser(adminUserId, targetUserId, "192.168.1.10", "Mozilla/5.0");

        assertEquals(Enums.UserStatus.LOCKED_BY_ADMIN, targetUser.getStatus());
        assertEquals(0, targetUser.getFailedAttempts());
        assertEquals(0, targetUser.getLockLevel());
        assertNull(targetUser.getLockedUntil());

        verify(userRepository).save(targetUser);
        verify(refreshTokenService).revokeFamily(familyId1);
        verify(refreshTokenService).revokeFamily(familyId2);
        verify(redisService).set(eq("uvt:" + targetUserId), eq(String.valueOf(fixedInstant.getEpochSecond())), eq(Duration.ofDays(30)));

        ArgumentCaptor<AuditService.BaseEventPayload> payloadCaptor = ArgumentCaptor.forClass(AuditService.BaseEventPayload.class);
        verify(auditService).recordEvent(
                eq(targetUserId),
                eq(Enums.AuditEventType.ADMIN_LOCKED),
                eq(Enums.AuditOutcome.SUCCESS),
                eq("192.168.1.10"),
                eq("Mozilla/5.0"),
                eq("User locked by admin"),
                eq(Enums.OutboxTopic.AUTH_EVENTS),
                payloadCaptor.capture()
        );

        AuditService.BaseEventPayload payload = payloadCaptor.getValue();
        assertEquals("ADMIN_LOCKED", payload.type());
        assertEquals(targetUserId, payload.userId());
        assertEquals(fixedInstant, payload.occurredAt());
    }

    @Test
    void unlockUserNotFoundThrowsNotFoundException() {
        UUID adminUserId = UUID.randomUUID();
        UUID targetUserId = UUID.randomUUID();

        when(userRepository.findById(targetUserId)).thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () ->
                adminService.unlockUser(adminUserId, targetUserId, "127.0.0.1", "Agent")
        );

        assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
        assertEquals("USER_NOT_FOUND", ex.getCode());
        assertEquals("User not found", ex.getMessage());

        verify(userRepository).findById(targetUserId);
        verifyNoInteractions(refreshTokenRepository);
        verifyNoInteractions(redisService);
        verifyNoInteractions(auditService);
    }

    @Test
    void unlockUserSuccess() {
        UUID adminUserId = UUID.randomUUID();
        UUID targetUserId = UUID.randomUUID();

        User targetUser = new User(
                targetUserId, "target@example.com", "hash", "Target",
                Enums.UserStatus.LOCKED_BY_ADMIN, fixedInstant, fixedInstant, fixedInstant
        );
        targetUser.setFailedAttempts(5);
        targetUser.setLockLevel(2);
        targetUser.setLockedUntil(fixedInstant.plusSeconds(3600));

        when(userRepository.findById(targetUserId)).thenReturn(Optional.of(targetUser));

        adminService.unlockUser(adminUserId, targetUserId, "10.0.0.5", "AdminAgent");

        assertEquals(Enums.UserStatus.ACTIVE, targetUser.getStatus());
        assertEquals(0, targetUser.getFailedAttempts());
        assertEquals(0, targetUser.getLockLevel());
        assertNull(targetUser.getLockedUntil());

        verify(userRepository).save(targetUser);
        verifyNoInteractions(refreshTokenRepository);
        verifyNoInteractions(refreshTokenService);
        verifyNoInteractions(redisService);

        ArgumentCaptor<AuditService.BaseEventPayload> payloadCaptor = ArgumentCaptor.forClass(AuditService.BaseEventPayload.class);
        verify(auditService).recordEvent(
                eq(targetUserId),
                eq(Enums.AuditEventType.ADMIN_UNLOCKED),
                eq(Enums.AuditOutcome.SUCCESS),
                eq("10.0.0.5"),
                eq("AdminAgent"),
                eq("User unlocked by admin"),
                eq(Enums.OutboxTopic.AUTH_EVENTS),
                payloadCaptor.capture()
        );

        AuditService.BaseEventPayload payload = payloadCaptor.getValue();
        assertEquals("ADMIN_UNLOCKED", payload.type());
        assertEquals(targetUserId, payload.userId());
        assertEquals(fixedInstant, payload.occurredAt());
    }
}
