package com.example.auth.service;

import com.example.auth.config.AuthProperties;
import com.example.auth.domain.Enums;
import com.example.auth.domain.RefreshToken;
import com.example.auth.domain.User;
import com.example.auth.infra.CryptoService;
import com.example.auth.repository.RefreshTokenRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RefreshTokenServiceTest {

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @Mock
    private CryptoService cryptoService;

    @Mock
    private AuthProperties authProperties;

    private Clock clock;
    private RefreshTokenService refreshTokenService;

    private final Instant fixedInstant = Instant.parse("2026-01-01T12:00:00Z");

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));
        refreshTokenService = new RefreshTokenService(
                refreshTokenRepository,
                cryptoService,
                authProperties,
                clock
        );
    }

    @Test
    void createRefreshTokenSuccess() {
        UUID userId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        when(authProperties.refreshTokenAbsoluteLifetimeDays()).thenReturn(30);
        when(cryptoService.generateRandomBase64Url(32)).thenReturn("random-raw-token");
        when(cryptoService.sha256Hex("random-raw-token")).thenReturn("token-hash-123");

        RefreshTokenService.CreatedRefreshTokenResult result = refreshTokenService.createRefreshToken(
                user, "Chrome", "127.0.0.1", "Mozilla/5.0"
        );

        assertNotNull(result);
        assertEquals("random-raw-token", result.rawToken());
        assertNotNull(result.familyId());
        assertEquals(fixedInstant.plusSeconds(30L * 24 * 60 * 60), result.expiresAt());

        ArgumentCaptor<RefreshToken> captor = ArgumentCaptor.forClass(RefreshToken.class);
        verify(refreshTokenRepository).save(captor.capture());
        RefreshToken saved = captor.getValue();
        assertEquals(user, saved.getUser());
        assertEquals("token-hash-123", saved.getTokenHash());
        assertEquals("Chrome", saved.getDeviceName());
        assertEquals("127.0.0.1", saved.getIpAddress());
        assertEquals("Mozilla/5.0", saved.getUserAgent());
        assertEquals(fixedInstant, saved.getCreatedAt());
        assertEquals(fixedInstant, saved.getLastUsedAt());
        assertNull(saved.getRevokedAt());
        assertNull(saved.getReplacedBy());
    }

    @Test
    void rotateRefreshTokenSuccess() {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        String rawToken = "old-raw-token";
        String tokenHash = "old-token-hash";

        RefreshToken existingToken = new RefreshToken(
                UUID.randomUUID(),
                user,
                familyId,
                tokenHash,
                "Chrome",
                "127.0.0.1",
                "Mozilla/5.0",
                fixedInstant.minusSeconds(3600),
                fixedInstant.minusSeconds(3600),
                fixedInstant.plusSeconds(86400)
        );

        when(cryptoService.sha256Hex(rawToken)).thenReturn(tokenHash);
        when(refreshTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(existingToken));
        when(authProperties.refreshTokenIdleLifetimeDays()).thenReturn(7);
        when(authProperties.refreshTokenAbsoluteLifetimeDays()).thenReturn(30);
        when(cryptoService.generateRandomBase64Url(32)).thenReturn("new-raw-token");
        when(cryptoService.sha256Hex("new-raw-token")).thenReturn("new-token-hash");

        RefreshTokenService.CreatedRefreshTokenResult result = refreshTokenService.rotateRefreshToken(
                rawToken, "Chrome", "127.0.0.1", "Mozilla/5.0"
        );

        assertNotNull(result);
        assertEquals("new-raw-token", result.rawToken());
        assertEquals(familyId, result.familyId());

        assertNotNull(existingToken.getRevokedAt());
        assertEquals(fixedInstant, existingToken.getRevokedAt());
        assertNotNull(existingToken.getReplacedBy());

        verify(refreshTokenRepository, atLeast(1)).save(any(RefreshToken.class));
    }

    @Test
    void rotateRefreshTokenNotFoundThrowsReuseException() {
        String rawToken = "missing-token";
        String tokenHash = "missing-hash";

        when(cryptoService.sha256Hex(rawToken)).thenReturn(tokenHash);
        when(refreshTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.empty());

        RefreshTokenService.RefreshTokenReuseException ex = assertThrows(
                RefreshTokenService.RefreshTokenReuseException.class,
                () -> refreshTokenService.rotateRefreshToken(rawToken, "Chrome", "127.0.0.1", "Agent")
        );

        assertEquals("Refresh token not found", ex.getMessage());
        assertNull(ex.getUserId());
    }

    @Test
    void rotateRefreshTokenAlreadyRevokedThrowsReuseExceptionAndRevokesFamily() {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        String rawToken = "revoked-token";
        String tokenHash = "revoked-hash";

        RefreshToken existingToken = new RefreshToken(
                UUID.randomUUID(),
                user,
                familyId,
                tokenHash,
                "Chrome",
                "127.0.0.1",
                "Mozilla/5.0",
                fixedInstant.minusSeconds(7200),
                fixedInstant.minusSeconds(3600),
                fixedInstant.plusSeconds(86400)
        );
        existingToken.setRevokedAt(fixedInstant.minusSeconds(1800));

        when(cryptoService.sha256Hex(rawToken)).thenReturn(tokenHash);
        when(refreshTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(existingToken));
        when(refreshTokenRepository.findByFamilyId(familyId)).thenReturn(List.of(existingToken));

        RefreshTokenService.RefreshTokenReuseException ex = assertThrows(
                RefreshTokenService.RefreshTokenReuseException.class,
                () -> refreshTokenService.rotateRefreshToken(rawToken, "Chrome", "127.0.0.1", "Agent")
        );

        assertEquals("Refresh token reuse detected", ex.getMessage());
        assertEquals(userId, ex.getUserId());
        verify(refreshTokenRepository).findByFamilyId(familyId);
    }

    @Test
    void rotateRefreshTokenExpiredThrowsException() {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        String rawToken = "expired-token";
        String tokenHash = "expired-hash";

        RefreshToken existingToken = new RefreshToken(
                UUID.randomUUID(),
                user,
                familyId,
                tokenHash,
                "Chrome",
                "127.0.0.1",
                "Mozilla/5.0",
                fixedInstant.minusSeconds(7200),
                fixedInstant.minusSeconds(3600),
                fixedInstant.minusSeconds(10) // already expired
        );

        when(cryptoService.sha256Hex(rawToken)).thenReturn(tokenHash);
        when(refreshTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(existingToken));

        RefreshTokenService.RefreshTokenException ex = assertThrows(
                RefreshTokenService.RefreshTokenException.class,
                () -> refreshTokenService.rotateRefreshToken(rawToken, "Chrome", "127.0.0.1", "Agent")
        );

        assertEquals("Refresh token expired", ex.getMessage());
    }

    @Test
    void rotateRefreshTokenIdleTimeoutExceededThrowsExceptionAndRevokesFamily() {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        String rawToken = "idle-token";
        String tokenHash = "idle-hash";

        // Last used 8 days ago, idle limit is 7 days
        Instant lastUsed = fixedInstant.minusSeconds(8L * 24 * 60 * 60);

        RefreshToken existingToken = new RefreshToken(
                UUID.randomUUID(),
                user,
                familyId,
                tokenHash,
                "Chrome",
                "127.0.0.1",
                "Mozilla/5.0",
                fixedInstant.minusSeconds(20L * 24 * 60 * 60),
                lastUsed,
                fixedInstant.plusSeconds(10000)
        );

        when(cryptoService.sha256Hex(rawToken)).thenReturn(tokenHash);
        when(refreshTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(existingToken));
        when(authProperties.refreshTokenIdleLifetimeDays()).thenReturn(7);
        when(refreshTokenRepository.findByFamilyId(familyId)).thenReturn(List.of(existingToken));

        RefreshTokenService.RefreshTokenException ex = assertThrows(
                RefreshTokenService.RefreshTokenException.class,
                () -> refreshTokenService.rotateRefreshToken(rawToken, "Chrome", "127.0.0.1", "Agent")
        );

        assertEquals("Refresh token idle timeout exceeded", ex.getMessage());
        verify(refreshTokenRepository).findByFamilyId(familyId);
    }

    @Test
    void revokeTokenByRawHashSuccessWhenTokenExistsAndNotRevoked() {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        String rawToken = "token-to-revoke";
        String tokenHash = "hash-to-revoke";

        RefreshToken token = new RefreshToken(
                UUID.randomUUID(),
                user,
                familyId,
                tokenHash,
                "Chrome",
                "127.0.0.1",
                "Mozilla/5.0",
                fixedInstant,
                fixedInstant,
                fixedInstant.plusSeconds(3600)
        );

        when(cryptoService.sha256Hex(rawToken)).thenReturn(tokenHash);
        when(refreshTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(token));

        refreshTokenService.revokeTokenByRawHash(rawToken);

        assertNotNull(token.getRevokedAt());
        assertEquals(fixedInstant, token.getRevokedAt());
        verify(refreshTokenRepository).save(token);
    }

    @Test
    void revokeTokenByRawHashDoesNothingWhenAlreadyRevoked() {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        String rawToken = "token-already-revoked";
        String tokenHash = "hash-already-revoked";

        RefreshToken token = new RefreshToken(
                UUID.randomUUID(),
                user,
                familyId,
                tokenHash,
                "Chrome",
                "127.0.0.1",
                "Mozilla/5.0",
                fixedInstant,
                fixedInstant,
                fixedInstant.plusSeconds(3600)
        );
        token.setRevokedAt(fixedInstant.minusSeconds(100));

        when(cryptoService.sha256Hex(rawToken)).thenReturn(tokenHash);
        when(refreshTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(token));

        refreshTokenService.revokeTokenByRawHash(rawToken);

        verify(refreshTokenRepository, never()).save(token);
    }

    @Test
    void revokeFamilySuccess() {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        User user = new User(userId, "test@example.com", "hash", "Name", Enums.UserStatus.ACTIVE, fixedInstant, fixedInstant, fixedInstant);

        RefreshToken token1 = new RefreshToken(
                UUID.randomUUID(), user, familyId, "hash1", "Dev1", "127.0.0.1", "Agent", fixedInstant, fixedInstant, fixedInstant.plusSeconds(3600)
        );
        RefreshToken token2 = new RefreshToken(
                UUID.randomUUID(), user, familyId, "hash2", "Dev2", "127.0.0.1", "Agent", fixedInstant, fixedInstant, fixedInstant.plusSeconds(3600)
        );
        token2.setRevokedAt(fixedInstant.minusSeconds(50)); // already revoked

        when(refreshTokenRepository.findByFamilyId(familyId)).thenReturn(List.of(token1, token2));

        refreshTokenService.revokeFamily(familyId);

        assertNotNull(token1.getRevokedAt());
        assertEquals(fixedInstant, token1.getRevokedAt());
        verify(refreshTokenRepository).save(token1);
        verify(refreshTokenRepository, never()).save(token2);
    }
}
