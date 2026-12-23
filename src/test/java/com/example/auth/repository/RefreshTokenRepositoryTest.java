package com.example.auth.repository;

import com.example.auth.domain.Enums;
import com.example.auth.domain.RefreshToken;
import com.example.auth.domain.User;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RefreshTokenRepositoryTest {

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @Test
    void testFindByTokenHashFound() {
        UUID id = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(userId, "test@example.com", "hash", "Test", Enums.UserStatus.ACTIVE, now, now, now);
        
        String tokenHash = "a".repeat(64);
        RefreshToken token = new RefreshToken(id, user, familyId, tokenHash, "Device", "127.0.0.1", "Agent", now, now, now.plusSeconds(3600));

        when(refreshTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(token));

        Optional<RefreshToken> found = refreshTokenRepository.findByTokenHash(tokenHash);
        assertTrue(found.isPresent());
        assertEquals(tokenHash, found.get().getTokenHash());
        verify(refreshTokenRepository).findByTokenHash(tokenHash);
    }

    @Test
    void testFindByTokenHashNotFound() {
        String tokenHash = "b".repeat(64);
        when(refreshTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.empty());

        Optional<RefreshToken> found = refreshTokenRepository.findByTokenHash(tokenHash);
        assertFalse(found.isPresent());
        verify(refreshTokenRepository).findByTokenHash(tokenHash);
    }

    @Test
    void testFindByUserIdAndRevokedAtIsNull() {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(userId, "test@example.com", "hash", "Test", Enums.UserStatus.ACTIVE, now, now, now);
        
        RefreshToken token = new RefreshToken(UUID.randomUUID(), user, familyId, "c".repeat(64), "Device", "127.0.0.1", "Agent", now, now, now.plusSeconds(3600));

        when(refreshTokenRepository.findByUserIdAndRevokedAtIsNull(userId)).thenReturn(List.of(token));

        List<RefreshToken> tokens = refreshTokenRepository.findByUserIdAndRevokedAtIsNull(userId);
        assertNotNull(tokens);
        assertEquals(1, tokens.size());
        assertNull(tokens.get(0).getRevokedAt());
        verify(refreshTokenRepository).findByUserIdAndRevokedAtIsNull(userId);
    }

    @Test
    void testFindByFamilyId() {
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(userId, "test@example.com", "hash", "Test", Enums.UserStatus.ACTIVE, now, now, now);
        
        RefreshToken token = new RefreshToken(UUID.randomUUID(), user, familyId, "d".repeat(64), "Device", "127.0.0.1", "Agent", now, now, now.plusSeconds(3600));

        when(refreshTokenRepository.findByFamilyId(familyId)).thenReturn(List.of(token));

        List<RefreshToken> tokens = refreshTokenRepository.findByFamilyId(familyId);
        assertNotNull(tokens);
        assertEquals(1, tokens.size());
        assertEquals(familyId, tokens.get(0).getFamilyId());
        verify(refreshTokenRepository).findByFamilyId(familyId);
    }

    @Test
    void testDeleteAllByExpiresAtBefore() {
        Instant now = Instant.now();
        doNothing().when(refreshTokenRepository).deleteAllByExpiresAtBefore(now);

        refreshTokenRepository.deleteAllByExpiresAtBefore(now);

        verify(refreshTokenRepository).deleteAllByExpiresAtBefore(now);
    }
}
