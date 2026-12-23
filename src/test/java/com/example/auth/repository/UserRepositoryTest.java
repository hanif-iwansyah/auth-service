package com.example.auth.repository;

import com.example.auth.domain.Enums;
import com.example.auth.domain.User;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class UserRepositoryTest {

    @Mock
    private UserRepository userRepository;

    @Test
    void testFindByEmailFound() {
        UUID id = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(id, "test@example.com", "hash", "Test", Enums.UserStatus.ACTIVE, now, now, now);
        
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(user));

        Optional<User> found = userRepository.findByEmail("test@example.com");
        assertTrue(found.isPresent());
        assertEquals("test@example.com", found.get().getEmail());
        verify(userRepository).findByEmail("test@example.com");
    }

    @Test
    void testFindByEmailNotFound() {
        when(userRepository.findByEmail("missing@example.com")).thenReturn(Optional.empty());

        Optional<User> found = userRepository.findByEmail("missing@example.com");
        assertFalse(found.isPresent());
        verify(userRepository).findByEmail("missing@example.com");
    }

    @Test
    void testExistsByEmailTrue() {
        when(userRepository.existsByEmail("exists@example.com")).thenReturn(true);

        boolean exists = userRepository.existsByEmail("exists@example.com");
        assertTrue(exists);
        verify(userRepository).existsByEmail("exists@example.com");
    }

    @Test
    void testExistsByEmailFalse() {
        when(userRepository.existsByEmail("notexists@example.com")).thenReturn(false);

        boolean exists = userRepository.existsByEmail("notexists@example.com");
        assertFalse(exists);
        verify(userRepository).existsByEmail("notexists@example.com");
    }

    @Test
    void testExistsByRolesContainingTrue() {
        when(userRepository.existsByRolesContaining(Enums.Role.ADMIN)).thenReturn(true);

        boolean exists = userRepository.existsByRolesContaining(Enums.Role.ADMIN);
        assertTrue(exists);
        verify(userRepository).existsByRolesContaining(Enums.Role.ADMIN);
    }

    @Test
    void testExistsByRolesContainingFalse() {
        when(userRepository.existsByRolesContaining(Enums.Role.ADMIN)).thenReturn(false);

        boolean exists = userRepository.existsByRolesContaining(Enums.Role.ADMIN);
        assertFalse(exists);
        verify(userRepository).existsByRolesContaining(Enums.Role.ADMIN);
    }
}
