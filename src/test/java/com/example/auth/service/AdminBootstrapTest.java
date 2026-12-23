package com.example.auth.service;

import com.example.auth.config.AuthProperties;
import com.example.auth.domain.Enums;
import com.example.auth.domain.User;
import com.example.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.context.event.ApplicationReadyEvent;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AdminBootstrapTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private AuthProperties authProperties;

    @Mock
    private PasswordPolicy passwordPolicy;

    @Mock
    private AuditService auditService;

    private Clock clock;
    private AdminBootstrap adminBootstrap;

    private final Instant fixedInstant = Instant.parse("2026-01-01T12:00:00Z");

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(fixedInstant, ZoneId.of("UTC"));
        adminBootstrap = new AdminBootstrap(
                userRepository,
                authProperties,
                passwordPolicy,
                auditService,
                clock
        );
    }

    @Test
    void bootstrapAdminReturnsEarlyWhenEmailOrPasswordNullOrBlank() {
        when(authProperties.bootstrapAdminEmail()).thenReturn(null);
        when(authProperties.bootstrapAdminPassword()).thenReturn("Password123!");

        adminBootstrap.bootstrapAdmin();

        verify(authProperties).bootstrapAdminEmail();
        verifyNoInteractions(userRepository);
        verifyNoInteractions(passwordPolicy);
        verifyNoInteractions(auditService);

        when(authProperties.bootstrapAdminEmail()).thenReturn("   ");
        when(authProperties.bootstrapAdminPassword()).thenReturn("Password123!");

        adminBootstrap.bootstrapAdmin();

        when(authProperties.bootstrapAdminEmail()).thenReturn("admin@example.com");
        when(authProperties.bootstrapAdminPassword()).thenReturn(null);

        adminBootstrap.bootstrapAdmin();

        when(authProperties.bootstrapAdminEmail()).thenReturn("admin@example.com");
        when(authProperties.bootstrapAdminPassword()).thenReturn("   ");

        adminBootstrap.bootstrapAdmin();

        verifyNoInteractions(userRepository);
        verifyNoInteractions(passwordPolicy);
        verifyNoInteractions(auditService);
    }

    @Test
    void bootstrapAdminReturnsEarlyWhenAdminAlreadyExists() {
        when(authProperties.bootstrapAdminEmail()).thenReturn("admin@example.com");
        when(authProperties.bootstrapAdminPassword()).thenReturn("Password123!");
        when(userRepository.existsByRolesContaining(Enums.Role.ADMIN)).thenReturn(true);

        adminBootstrap.bootstrapAdmin();

        verify(userRepository).existsByRolesContaining(Enums.Role.ADMIN);
        verify(passwordPolicy, never()).validate(anyString(), anyString());
        verify(userRepository, never()).save(any());
        verifyNoInteractions(auditService);
    }

    @Test
    void bootstrapAdminSuccessWhenNoAdminExists() {
        when(authProperties.bootstrapAdminEmail()).thenReturn("  Admin@Example.com  ");
        when(authProperties.bootstrapAdminPassword()).thenReturn("Password123!");
        when(userRepository.existsByRolesContaining(Enums.Role.ADMIN)).thenReturn(false);

        adminBootstrap.bootstrapAdmin();

        verify(passwordPolicy).validate("Password123!", "admin@example.com");

        ArgumentCaptor<User> userCaptor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(userCaptor.capture());

        User savedUser = userCaptor.getValue();
        assertEquals("admin@example.com", savedUser.getEmail());
        assertEquals("Bootstrap Admin", savedUser.getDisplayName());
        assertEquals(Enums.UserStatus.ACTIVE, savedUser.getStatus());
        assertEquals(fixedInstant, savedUser.getCreatedAt());
        assertEquals(fixedInstant, savedUser.getUpdatedAt());
        assertEquals(fixedInstant, savedUser.getPasswordChangedAt());
        assertNotNull(savedUser.getPasswordHash());
        assertNotNull(savedUser.getRoles());
        assertTrue(savedUser.getRoles().contains(Enums.Role.USER));
        assertTrue(savedUser.getRoles().contains(Enums.Role.ADMIN));

        ArgumentCaptor<AuditService.BaseEventPayload> payloadCaptor = ArgumentCaptor.forClass(AuditService.BaseEventPayload.class);
        verify(auditService).recordEvent(
                eq(savedUser.getId()),
                eq(Enums.AuditEventType.USER_REGISTERED),
                eq(Enums.AuditOutcome.SUCCESS),
                eq("127.0.0.1"),
                eq("SystemBootstrap"),
                eq("Bootstrap admin user created successfully"),
                eq(Enums.OutboxTopic.AUTH_EVENTS),
                payloadCaptor.capture()
        );

        AuditService.BaseEventPayload payload = payloadCaptor.getValue();
        assertEquals("USER_REGISTERED", payload.type());
        assertEquals(savedUser.getId(), payload.userId());
        assertEquals(fixedInstant, payload.occurredAt());
    }
}
