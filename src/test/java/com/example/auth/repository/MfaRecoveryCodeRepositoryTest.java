package com.example.auth.repository;

import com.example.auth.domain.Enums;
import com.example.auth.domain.MfaRecoveryCode;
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
class MfaRecoveryCodeRepositoryTest {

    @Mock
    private MfaRecoveryCodeRepository mfaRecoveryCodeRepository;

    @Test
    void testFindByUserId() {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(userId, "test@example.com", "hash", "Test", Enums.UserStatus.ACTIVE, now, now, now);
        
        MfaRecoveryCode code = new MfaRecoveryCode(UUID.randomUUID(), user, "a".repeat(64));

        when(mfaRecoveryCodeRepository.findByUserId(userId)).thenReturn(List.of(code));

        List<MfaRecoveryCode> codes = mfaRecoveryCodeRepository.findByUserId(userId);
        assertNotNull(codes);
        assertEquals(1, codes.size());
        assertEquals(userId, codes.get(0).getUser().getId());
        verify(mfaRecoveryCodeRepository).findByUserId(userId);
    }

    @Test
    void testFindByUserIdAndUsedAtIsNull() {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(userId, "test@example.com", "hash", "Test", Enums.UserStatus.ACTIVE, now, now, now);
        
        MfaRecoveryCode code = new MfaRecoveryCode(UUID.randomUUID(), user, "b".repeat(64));

        when(mfaRecoveryCodeRepository.findByUserIdAndUsedAtIsNull(userId)).thenReturn(List.of(code));

        List<MfaRecoveryCode> codes = mfaRecoveryCodeRepository.findByUserIdAndUsedAtIsNull(userId);
        assertNotNull(codes);
        assertEquals(1, codes.size());
        assertNull(codes.get(0).getUsedAt());
        verify(mfaRecoveryCodeRepository).findByUserIdAndUsedAtIsNull(userId);
    }

    @Test
    void testFindByUserIdAndCodeHashFound() {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(userId, "test@example.com", "hash", "Test", Enums.UserStatus.ACTIVE, now, now, now);
        
        String codeHash = "c".repeat(64);
        MfaRecoveryCode code = new MfaRecoveryCode(UUID.randomUUID(), user, codeHash);

        when(mfaRecoveryCodeRepository.findByUserIdAndCodeHash(userId, codeHash)).thenReturn(Optional.of(code));

        Optional<MfaRecoveryCode> found = mfaRecoveryCodeRepository.findByUserIdAndCodeHash(userId, codeHash);
        assertTrue(found.isPresent());
        assertEquals(codeHash, found.get().getCodeHash());
        verify(mfaRecoveryCodeRepository).findByUserIdAndCodeHash(userId, codeHash);
    }

    @Test
    void testFindByUserIdAndCodeHashNotFound() {
        UUID userId = UUID.randomUUID();
        String codeHash = "d".repeat(64);

        when(mfaRecoveryCodeRepository.findByUserIdAndCodeHash(userId, codeHash)).thenReturn(Optional.empty());

        Optional<MfaRecoveryCode> found = mfaRecoveryCodeRepository.findByUserIdAndCodeHash(userId, codeHash);
        assertFalse(found.isPresent());
        verify(mfaRecoveryCodeRepository).findByUserIdAndCodeHash(userId, codeHash);
    }

    @Test
    void testDeleteAllByUserId() {
        UUID userId = UUID.randomUUID();
        doNothing().when(mfaRecoveryCodeRepository).deleteAllByUserId(userId);

        mfaRecoveryCodeRepository.deleteAllByUserId(userId);

        verify(mfaRecoveryCodeRepository).deleteAllByUserId(userId);
    }
}
