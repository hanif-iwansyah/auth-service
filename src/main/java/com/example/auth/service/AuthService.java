package com.example.auth.service;

import com.example.auth.config.AuthProperties;
import com.example.auth.domain.Enums;
import com.example.auth.domain.OneTimeToken;
import com.example.auth.domain.RefreshToken;
import com.example.auth.domain.User;
import com.example.auth.dto.Dtos;
import com.example.auth.exception.ApiException;
import com.example.auth.infra.CryptoService;
import com.example.auth.infra.RedisService;
import com.example.auth.repository.OneTimeTokenRepository;
import com.example.auth.repository.RefreshTokenRepository;
import com.example.auth.repository.UserRepository;

import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final OneTimeTokenRepository oneTimeTokenRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordPolicy passwordPolicy;
    private final CryptoService cryptoService;
    private final RefreshTokenService refreshTokenService;
    private final MfaService mfaService;
    private final AuditService auditService;
    private final RedisService redisService;
    private final AuthProperties authProperties;
    private final Clock clock;

    private final Argon2PasswordEncoder argon2PasswordEncoder =
            new Argon2PasswordEncoder(16, 32, 1, 19456, 2);

    public AuthService(UserRepository userRepository,
                       OneTimeTokenRepository oneTimeTokenRepository,
                       RefreshTokenRepository refreshTokenRepository,
                       PasswordPolicy passwordPolicy,
                       CryptoService cryptoService,
                       RefreshTokenService refreshTokenService,
                       MfaService mfaService,
                       AuditService auditService,
                       RedisService redisService,
                       AuthProperties authProperties,
                       Clock clock) {
        this.userRepository = userRepository;
        this.oneTimeTokenRepository = oneTimeTokenRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordPolicy = passwordPolicy;
        this.cryptoService = cryptoService;
        this.refreshTokenService = refreshTokenService;
        this.mfaService = mfaService;
        this.auditService = auditService;
        this.redisService = redisService;
        this.authProperties = authProperties;
        this.clock = clock;
    }

    @Transactional
    public void register(Dtos.RegisterRequest request, String ipAddress, String userAgent) {
        String trimmedEmail = request.email().trim().toLowerCase();
        
        if (userRepository.existsByEmail(trimmedEmail)) {
            auditService.recordEvent(
                    null,
                    Enums.AuditEventType.REGISTRATION_ATTEMPT_EXISTING_EMAIL,
                    Enums.AuditOutcome.SUCCESS,
                    ipAddress,
                    userAgent,
                    "Attempt to register existing email",
                    Enums.OutboxTopic.AUTH_NOTIFICATIONS,
                    new AuditService.NotificationPayload(
                            "REGISTRATION_ATTEMPT_EXISTING_EMAIL",
                            null,
                            trimmedEmail,
                            null,
                            Instant.now(clock)
                    )
            );
            return;
        }

        passwordPolicy.validate(request.password(), trimmedEmail);

        String passwordHash = argon2PasswordEncoder.encode(request.password());
        Instant now = Instant.now(clock);
        UUID userId = UUID.randomUUID();

        User user = new User(
                userId,
                trimmedEmail,
                passwordHash,
                request.displayName(),
                Enums.UserStatus.PENDING_VERIFICATION,
                now,
                now,
                now
        );
        Set<Enums.Role> roles = new HashSet<>();
        roles.add(Enums.Role.USER);
        user.setRoles(roles);
        userRepository.save(user);

        String rawToken = cryptoService.generateRandomBase64Url(32);
        String tokenHash = cryptoService.sha256Hex(rawToken);
        Instant expiresAt = now.plus(24, ChronoUnit.HOURS);

        OneTimeToken oneTimeToken = new OneTimeToken(
                UUID.randomUUID(),
                user,
                Enums.OneTimeTokenPurpose.EMAIL_VERIFICATION,
                tokenHash,
                expiresAt,
                now
        );
        oneTimeTokenRepository.save(oneTimeToken);

        auditService.recordEvent(
                userId,
                Enums.AuditEventType.USER_REGISTERED,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "User registered successfully",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("USER_REGISTERED", userId, now)
        );

        auditService.recordEvent(
                userId,
                Enums.AuditEventType.PASSWORD_RESET_REQUESTED,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "Email verification requested",
                Enums.OutboxTopic.AUTH_NOTIFICATIONS,
                new AuditService.NotificationPayload(
                        "EMAIL_VERIFICATION_REQUESTED",
                        userId,
                        trimmedEmail,
                        rawToken,
                        now
                )
        );
    }

    @Transactional
    public void verifyEmail(Dtos.VerifyEmailRequest request, String ipAddress, String userAgent) {
        String tokenHash = cryptoService.sha256Hex(request.token());
        Instant now = Instant.now(clock);

        OneTimeToken ott = oneTimeTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "INVALID_TOKEN", "Invalid or expired token"));

        if (ott.getUsedAt() != null || now.isAfter(ott.getExpiresAt()) || ott.getPurpose() != Enums.OneTimeTokenPurpose.EMAIL_VERIFICATION) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_TOKEN", "Invalid or expired token");
        }

        ott.setUsedAt(now);
        oneTimeTokenRepository.save(ott);

        User user = ott.getUser();
        user.setStatus(Enums.UserStatus.ACTIVE);
        userRepository.save(user);

        auditService.recordEvent(
                user.getId(),
                Enums.AuditEventType.EMAIL_VERIFIED,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "Email verified successfully",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("EMAIL_VERIFIED", user.getId(), now)
        );
    }

    @Transactional
    public LoginResult login(Dtos.LoginRequest request, String ipAddress, String userAgent) {
        String trimmedEmail = request.email().trim().toLowerCase();
        Instant now = Instant.now(clock);

        Optional<User> userOpt = userRepository.findByEmail(trimmedEmail);
        if (userOpt.isEmpty()) {
            argon2PasswordEncoder.matches(request.password(), "$argon2id$v=19$m=19456,t=2,p=1$ZHVtbXlzYWx0ZHVtbXlzYWx0$dummyhashdummyhashdummyhashdummyhashdummyhashdummy");
            
            auditService.recordEvent(
                    null,
                    Enums.AuditEventType.LOGIN_FAILED,
                    Enums.AuditOutcome.FAILURE,
                    ipAddress,
                    userAgent,
                    "Login failed: unknown email",
                    Enums.OutboxTopic.AUTH_EVENTS,
                    new AuditService.BaseEventPayload("LOGIN_FAILED", null, now)
            );

            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid credentials");
        }

        User user = userOpt.get();

        if (user.getLockedUntil() != null && now.isBefore(user.getLockedUntil())) {
            auditService.recordEvent(
                    user.getId(),
                    Enums.AuditEventType.LOGIN_FAILED,
                    Enums.AuditOutcome.FAILURE,
                    ipAddress,
                    userAgent,
                    "Login failed: account locked",
                    Enums.OutboxTopic.AUTH_EVENTS,
                    new AuditService.BaseEventPayload("LOGIN_FAILED", user.getId(), now)
            );
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid credentials");
        }

        if (user.getStatus() == Enums.UserStatus.LOCKED_BY_ADMIN) {
            auditService.recordEvent(
                    user.getId(),
                    Enums.AuditEventType.LOGIN_FAILED,
                    Enums.AuditOutcome.FAILURE,
                    ipAddress,
                    userAgent,
                    "Login failed: locked by admin",
                    Enums.OutboxTopic.AUTH_EVENTS,
                    new AuditService.BaseEventPayload("LOGIN_FAILED", user.getId(), now)
            );
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid credentials");
        }

        boolean passwordMatches = argon2PasswordEncoder.matches(request.password(), user.getPasswordHash());

        if (!passwordMatches) {
            handleFailedLogin(user, ipAddress, userAgent, now);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid credentials");
        }

        if (user.getStatus() == Enums.UserStatus.PENDING_VERIFICATION) {
            auditService.recordEvent(
                    user.getId(),
                    Enums.AuditEventType.LOGIN_FAILED,
                    Enums.AuditOutcome.FAILURE,
                    ipAddress,
                    userAgent,
                    "Login failed: email not verified",
                    Enums.OutboxTopic.AUTH_EVENTS,
                    new AuditService.BaseEventPayload("LOGIN_FAILED", user.getId(), now)
            );
            throw new ApiException(HttpStatus.FORBIDDEN, "EMAIL_NOT_VERIFIED", "Email address is not verified");
        }

        user.setFailedAttempts(0);
        user.setLockLevel(0);
        user.setLockedUntil(null);

        if (argon2PasswordEncoder.upgradeEncoding(user.getPasswordHash())) {
            user.setPasswordHash(argon2PasswordEncoder.encode(request.password()));
        }
        userRepository.save(user);

        if (user.isMfaEnabled()) {
            String mfaToken = mfaService.createMfaChallenge(user.getId());
            auditService.recordEvent(
                    user.getId(),
                    Enums.AuditEventType.MFA_CHALLENGE_ISSUED,
                    Enums.AuditOutcome.SUCCESS,
                    ipAddress,
                    userAgent,
                    "MFA challenge issued",
                    Enums.OutboxTopic.AUTH_EVENTS,
                    new AuditService.BaseEventPayload("MFA_CHALLENGE_ISSUED", user.getId(), now)
            );
            return new LoginResult(true, mfaToken, null);
        }

        RefreshTokenService.CreatedRefreshTokenResult tokenResult = refreshTokenService.createRefreshToken(
                user, request.deviceName(), ipAddress, userAgent
        );

        auditService.recordEvent(
                user.getId(),
                Enums.AuditEventType.LOGIN_SUCCEEDED,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "Login succeeded",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("LOGIN_SUCCEEDED", user.getId(), now)
        );

        return new LoginResult(false, null, tokenResult);
    }

    private void handleFailedLogin(User user, String ipAddress, String userAgent, Instant now) {
        int attempts = user.getFailedAttempts() + 1;
        user.setFailedAttempts(attempts);

        if (attempts >= 5) {
            int lockLevel = user.getLockLevel();
            long lockMinutes = 15L * (1L << lockLevel);
            if (lockMinutes > 1440) {
                lockMinutes = 1440;
            }
            Instant lockedUntil = now.plus(lockMinutes, ChronoUnit.MINUTES);
            user.setLockedUntil(lockedUntil);
            user.setLockLevel(Math.min(lockLevel + 1, 10));
            user.setFailedAttempts(0);

            userRepository.save(user);

            auditService.recordEvent(
                    user.getId(),
                    Enums.AuditEventType.ACCOUNT_LOCKED,
                    Enums.AuditOutcome.SUCCESS,
                    ipAddress,
                    userAgent,
                    "Account locked due to consecutive failed login attempts",
                    Enums.OutboxTopic.AUTH_EVENTS,
                    new AuditService.BaseEventPayload("ACCOUNT_LOCKED", user.getId(), now)
            );
        } else {
            userRepository.save(user);
        }

        auditService.recordEvent(
                user.getId(),
                Enums.AuditEventType.LOGIN_FAILED,
                Enums.AuditOutcome.FAILURE,
                ipAddress,
                userAgent,
                "Login failed: incorrect password",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("LOGIN_FAILED", user.getId(), now)
        );
    }

    @Transactional
    public void forgotPassword(Dtos.ForgotPasswordRequest request, String ipAddress, String userAgent) {
        String trimmedEmail = request.email().trim().toLowerCase();
        Instant now = Instant.now(clock);

        Optional<User> userOpt = userRepository.findByEmail(trimmedEmail);
        if (userOpt.isPresent()) {
            User user = userOpt.get();

            List<OneTimeToken> existingTokens = oneTimeTokenRepository.findByUserIdAndPurposeAndUsedAtIsNull(
                    user.getId(), Enums.OneTimeTokenPurpose.PASSWORD_RESET
            );
            for (OneTimeToken ott : existingTokens) {
                ott.setUsedAt(now);
                oneTimeTokenRepository.save(ott);
            }

            String rawToken = cryptoService.generateRandomBase64Url(32);
            String tokenHash = cryptoService.sha256Hex(rawToken);
            Instant expiresAt = now.plus(30, ChronoUnit.MINUTES);

            OneTimeToken newToken = new OneTimeToken(
                    UUID.randomUUID(),
                    user,
                    Enums.OneTimeTokenPurpose.PASSWORD_RESET,
                    tokenHash,
                    expiresAt,
                    now
            );
            oneTimeTokenRepository.save(newToken);

            auditService.recordEvent(
                    user.getId(),
                    Enums.AuditEventType.PASSWORD_RESET_REQUESTED,
                    Enums.AuditOutcome.SUCCESS,
                    ipAddress,
                    userAgent,
                    "Password reset requested",
                    Enums.OutboxTopic.AUTH_NOTIFICATIONS,
                    new AuditService.NotificationPayload(
                            "PASSWORD_RESET_REQUESTED",
                            user.getId(),
                            trimmedEmail,
                            rawToken,
                            now
                    )
            );
        }
    }

    @Transactional
    public void resetPassword(Dtos.ResetPasswordRequest request, String ipAddress, String userAgent) {
        String tokenHash = cryptoService.sha256Hex(request.token());
        Instant now = Instant.now(clock);

        OneTimeToken ott = oneTimeTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "INVALID_TOKEN", "Invalid or expired token"));

        if (ott.getUsedAt() != null || now.isAfter(ott.getExpiresAt()) || ott.getPurpose() != Enums.OneTimeTokenPurpose.PASSWORD_RESET) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_TOKEN", "Invalid or expired token");
        }

        User user = ott.getUser();
        passwordPolicy.validate(request.newPassword(), user.getEmail());

        ott.setUsedAt(now);
        oneTimeTokenRepository.save(ott);

        user.setPasswordHash(argon2PasswordEncoder.encode(request.newPassword()));
        user.setPasswordChangedAt(now);
        user.setFailedAttempts(0);
        user.setLockLevel(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        List<RefreshToken> activeTokens = refreshTokenRepository.findByUserIdAndRevokedAtIsNull(user.getId());
        for (RefreshToken token : activeTokens) {
            refreshTokenService.revokeFamily(token.getFamilyId());
        }

        redisService.set("uvt:" + user.getId(), String.valueOf(now.getEpochSecond()), Duration.ofDays(30));

        auditService.recordEvent(
                user.getId(),
                Enums.AuditEventType.PASSWORD_RESET_COMPLETED,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "Password reset completed",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("PASSWORD_RESET_COMPLETED", user.getId(), now)
        );
    }

    @Transactional
    public void changePassword(UUID userId, Dtos.PasswordChangeRequest request, String ipAddress, String userAgent) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "User not found"));

        if (!argon2PasswordEncoder.matches(request.currentPassword(), user.getPasswordHash())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid current password");
        }

        passwordPolicy.validate(request.newPassword(), user.getEmail());
        Instant now = Instant.now(clock);

        user.setPasswordHash(argon2PasswordEncoder.encode(request.newPassword()));
        user.setPasswordChangedAt(now);
        userRepository.save(user);

        redisService.set("uvt:" + user.getId(), String.valueOf(now.getEpochSecond()), Duration.ofDays(30));

        auditService.recordEvent(
                user.getId(),
                Enums.AuditEventType.PASSWORD_CHANGED,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "Password changed",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("PASSWORD_CHANGED", user.getId(), now)
        );
    }

    @Transactional
    public void logout(String refreshTokenRaw, String accessTokenJti, UUID userId, String ipAddress, String userAgent) {
        if (refreshTokenRaw != null && !refreshTokenRaw.isBlank()) {
            refreshTokenService.revokeTokenByRawHash(refreshTokenRaw);
        }

        if (accessTokenJti != null && !accessTokenJti.isBlank()) {
            redisService.set("revoked:jti:" + accessTokenJti, "revoked", Duration.ofMinutes(15));
        }

        auditService.recordEvent(
                userId,
                Enums.AuditEventType.LOGOUT,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "Logged out",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("LOGOUT", userId, Instant.now(clock))
        );
    }

    @Transactional
    public void logoutAll(UUID userId, String ipAddress, String userAgent) {
        List<RefreshToken> activeTokens = refreshTokenRepository.findByUserIdAndRevokedAtIsNull(userId);
        for (RefreshToken token : activeTokens) {
            refreshTokenService.revokeFamily(token.getFamilyId());
        }

        Instant now = Instant.now(clock);
        redisService.set("uvt:" + userId, String.valueOf(now.getEpochSecond()), Duration.ofDays(30));

        auditService.recordEvent(
                userId,
                Enums.AuditEventType.LOGOUT_ALL,
                Enums.AuditOutcome.SUCCESS,
                ipAddress,
                userAgent,
                "Logged out from all sessions",
                Enums.OutboxTopic.AUTH_EVENTS,
                new AuditService.BaseEventPayload("LOGOUT_ALL", userId, now)
        );
    }

    public record LoginResult(
            boolean mfaRequired,
            String mfaToken,
            RefreshTokenService.CreatedRefreshTokenResult tokenResult
    ) {}
}
