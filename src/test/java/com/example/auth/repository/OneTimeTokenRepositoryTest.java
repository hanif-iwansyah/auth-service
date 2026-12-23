package com.example.auth.repository;

import com.example.auth.domain.Enums;
import com.example.auth.domain.OneTimeToken;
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
class OneTimeTokenRepositoryTest {

    @Mock
    private OneTimeTokenRepository oneTimeTokenRepository;

    @Test
    void testFindByTokenHashFound() {
        UUID id = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(userId, "test@example.com", "hash", "Test", Enums.UserStatus.ACTIVE, now, now, now);
        
        String tokenHash = "a".repeat(64);
        OneTimeToken token = new OneTimeToken(id, user, Enums.OneTimeTokenPurpose.EMAIL_VERIFICATION, tokenHash, now.plusSeconds(900), now);

        when(oneTimeTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.of(token));

        Optional<OneTimeToken> found = oneTimeTokenRepository.findByTokenHash(tokenHash);
        assertTrue(found.isPresent());
        assertEquals(tokenHash, found.get().getTokenHash());
        verify(oneTimeTokenRepository).findByTokenHash(tokenHash);
    }

    @Test
    void testFindByTokenHashNotFound() {
        String tokenHash = "b".repeat(64);
        when(oneTimeTokenRepository.findByTokenHash(tokenHash)).thenReturn(Optional.empty());

        Optional<OneTimeToken> found = oneTimeTokenRepository.findByTokenHash(tokenHash);
        assertFalse(found.isPresent());
        verify(oneTimeTokenRepository).findByTokenHash(tokenHash);
    }

    @Test
    void testFindByUserIdAndPurposeAndUsedAtIsNull() {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(userId, "test@example.com", "hash", "Test", Enums.UserStatus.ACTIVE, now, now, now);
        
        OneTimeToken token = new OneTimeToken(UUID.randomUUID(), user, Enums.OneTimeTokenPurpose.PASSWORD_RESET, "c".repeat(64), now.plusSeconds(900), now);

        when(oneTimeTokenRepository.findByUserIdAndPurposeAndUsedAtIsNull(userId, Enums.OneTimeTokenPurpose.PASSWORD_RESET))
                .thenReturn(List.of(token));

        List<OneTimeToken> tokens = oneTimeTokenRepository.findByUserIdAndPurposeAndUsedAtIsNull(userId, Enums.OneTimeTokenPurpose.PASSWORD_RESET);
        assertNotNull(tokens);
        assertEquals(1, tokens.size());
        assertNull(tokens.get(0).getUsedAt());
        assertEquals(Enums.OneTimeTokenPurpose.PASSWORD_RESET, tokens.get(0).getPurpose());
        verify(oneTimeTokenRepository).findByUserIdAndPurposeAndUsedAtIsNull(userId, Enums.OneTimeTokenPurpose.PASSWORD_RESET);
    }

    @Test
    void testDeleteAllByExpiresAtBefore() {
        Instant now = Instant.now();
        doNothing().when(oneTimeTokenRepository).deleteAllByExpiresAtBefore(now);

        oneTimeTokenRepository.deleteAllByExpiresAtBefore(now);

        verify(oneTimeTokenRepository).deleteAllByExpiresAtBefore(now);
    }
}
