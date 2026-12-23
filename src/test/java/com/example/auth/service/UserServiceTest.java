package com.example.auth.service;

import com.example.auth.domain.Enums;
import com.example.auth.domain.User;
import com.example.auth.dto.Dtos;
import com.example.auth.exception.ApiException;
import com.example.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

    @Mock
    private UserRepository userRepository;

    private UserService userService;

    @BeforeEach
    void setUp() {
        userService = new UserService(userRepository);
    }

    @Test
    void getUserInfoSuccess() {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        User user = new User(
                userId,
                "test@example.com",
                "hash",
                "Test Display Name",
                Enums.UserStatus.ACTIVE,
                now,
                now,
                now
        );
        user.setRoles(Set.of(Enums.Role.USER, Enums.Role.ADMIN));
        user.setMfaEnabled(true);

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        Dtos.UserInfoResponse response = userService.getUserInfo(userId);

        assertNotNull(response);
        assertEquals(userId, response.id());
        assertEquals("test@example.com", response.email());
        assertEquals("Test Display Name", response.displayName());
        assertEquals(2, response.roles().size());
        assertTrue(response.roles().contains("USER"));
        assertTrue(response.roles().contains("ADMIN"));
        assertTrue(response.mfaEnabled());

        verify(userRepository).findById(userId);
    }

    @Test
    void getUserInfoUserNotFoundThrowsApiException() {
        UUID userId = UUID.randomUUID();
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        ApiException ex = assertThrows(ApiException.class, () -> userService.getUserInfo(userId));

        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
        assertEquals("UNAUTHORIZED", ex.getCode());
        assertEquals("User not found", ex.getMessage());

        verify(userRepository).findById(userId);
    }
}
