package com.example.auth.service;

import com.example.auth.config.AuthProperties;
import com.example.auth.domain.Enums;
import com.example.auth.domain.User;
import com.example.auth.repository.UserRepository;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

@Component
public class AdminBootstrap {

    private final UserRepository userRepository;
    private final AuthProperties authProperties;
    private final PasswordPolicy passwordPolicy;
    private final AuditService auditService;
    private final Clock clock;

    private final Argon2PasswordEncoder argon2PasswordEncoder =
            new Argon2PasswordEncoder(16, 32, 1, 19456, 2);

    public AdminBootstrap(UserRepository userRepository,
                          AuthProperties authProperties,
                          PasswordPolicy passwordPolicy,
                          AuditService auditService,
                          Clock clock) {
        this.userRepository = userRepository;
        this.authProperties = authProperties;
        this.passwordPolicy = passwordPolicy;
        this.auditService = auditService;
        this.clock = clock;
    }

    @EventListener(ApplicationReadyEvent.class)
    @Transactional
    public void bootstrapAdmin() {
        String adminEmail = authProperties.bootstrapAdminEmail();
        String adminPassword = authProperties.bootstrapAdminPassword();

        if (adminEmail == null || adminEmail.isBlank() || adminPassword == null || adminPassword.isBlank()) {
            return;
        }

        boolean adminExists = userRepository.existsByRolesContaining(Enums.Role.ADMIN);
        if (adminExists) {
            return;
        }

        String trimmedEmail = adminEmail.trim().toLowerCase();
        passwordPolicy.validate(adminPassword, trimmedEmail);

        String passwordHash = argon2PasswordEncoder.encode(adminPassword);
        Instant now = Instant.now(clock);
        UUID userId = UUID.randomUUID();

        User adminUser = new User(
                userId,
                trimmedEmail,
                passwordHash,
                "Bootstrap Admin",
                Enums.UserStatus.ACTIVE,
                now,
                now,
                now
        );

        Set<Enums.Role> roles = new HashSet<>();
        roles.add(Enums.Role.USER);
        roles.add(Enums.Role.ADMIN);
        adminUser.setRoles(roles);

        userRepository.save(adminUser);

        auditService.recordEvent(
                userId,
                Enums.AuditEventType.USER_REGISTERED,
                Enums.AuditOutcome.SUCCESS,
                "127.0.0.1",
                "SystemBootstrap",
                "Bootstrap admin user created successfully",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("USER_REGISTERED", userId, now)
        );
    }
}
