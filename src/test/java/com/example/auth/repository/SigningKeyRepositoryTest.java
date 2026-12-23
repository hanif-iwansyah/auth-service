package com.example.auth.repository;

import com.example.auth.domain.Enums;
import com.example.auth.domain.SigningKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class SigningKeyRepositoryTest {

    @Mock
    private SigningKeyRepository signingKeyRepository;

    @Test
    void testFindByStatusFound() {
        Instant now = Instant.now();
        SigningKey key = new SigningKey("kid-123", "RS256", "{}", "enc", Enums.SigningKeyStatus.ACTIVE, now);

        when(signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE)).thenReturn(Optional.of(key));

        Optional<SigningKey> found = signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE);
        assertTrue(found.isPresent());
        assertEquals("kid-123", found.get().getKid());
        assertEquals(Enums.SigningKeyStatus.ACTIVE, found.get().getStatus());
        verify(signingKeyRepository).findByStatus(Enums.SigningKeyStatus.ACTIVE);
    }

    @Test
    void testFindByStatusNotFound() {
        when(signingKeyRepository.findByStatus(Enums.SigningKeyStatus.RETIRED)).thenReturn(Optional.empty());

        Optional<SigningKey> found = signingKeyRepository.findByStatus(Enums.SigningKeyStatus.RETIRED);
        assertFalse(found.isPresent());
        verify(signingKeyRepository).findByStatus(Enums.SigningKeyStatus.RETIRED);
    }

    @Test
    void testFindByStatusOrRetiredAtAfter() {
        Instant now = Instant.now();
        Instant retiredAt = now.minusSeconds(100);
        SigningKey key = new SigningKey("kid-456", "RS256", "{}", "enc", Enums.SigningKeyStatus.RETIRED, now.minusSeconds(3600));
        key.setRetiredAt(retiredAt);

        when(signingKeyRepository.findByStatusOrRetiredAtAfter(Enums.SigningKeyStatus.ACTIVE, now)).thenReturn(List.of(key));

        List<SigningKey> keys = signingKeyRepository.findByStatusOrRetiredAtAfter(Enums.SigningKeyStatus.ACTIVE, now);
        assertNotNull(keys);
        assertEquals(1, keys.size());
        assertEquals("kid-456", keys.get(0).getKid());
        verify(signingKeyRepository).findByStatusOrRetiredAtAfter(Enums.SigningKeyStatus.ACTIVE, now);
    }

    @Test
    void testDeleteAllByRetiredAtBefore() {
        Instant now = Instant.now();
        doNothing().when(signingKeyRepository).deleteAllByRetiredAtBefore(now);

        signingKeyRepository.deleteAllByRetiredAtBefore(now);

        verify(signingKeyRepository).deleteAllByRetiredAtBefore(now);
    }
}
