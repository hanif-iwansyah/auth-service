package com.example.auth.service;

import com.example.auth.config.AuthProperties;
import com.example.auth.domain.RefreshToken;
import com.example.auth.domain.User;
import com.example.auth.infra.CryptoService;
import com.example.auth.repository.RefreshTokenRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class RefreshTokenService {

    private final RefreshTokenRepository refreshTokenRepository;
    private final CryptoService cryptoService;
    private final AuthProperties authProperties;
    private final Clock clock;

    public RefreshTokenService(RefreshTokenRepository refreshTokenRepository,
                               CryptoService cryptoService,
                               AuthProperties authProperties,
                               Clock clock) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.cryptoService = cryptoService;
        this.authProperties = authProperties;
        this.clock = clock;
    }

    @Transactional
    public CreatedRefreshTokenResult createRefreshToken(User user, String deviceName, String ipAddress, String userAgent) {
        UUID familyId = UUID.randomUUID();
        return generateAndSaveToken(user, familyId, deviceName, ipAddress, userAgent);
    }

    @Transactional
    public CreatedRefreshTokenResult rotateRefreshToken(String rawToken, String deviceName, String ipAddress, String userAgent) {
        String tokenHash = cryptoService.sha256Hex(rawToken);
        Instant now = Instant.now(clock);

        Optional<RefreshToken> existingOpt = refreshTokenRepository.findByTokenHash(tokenHash);
        if (existingOpt.isEmpty()) {
            throw new RefreshTokenReuseException("Refresh token not found", null);
        }

        RefreshToken existingToken = existingOpt.get();

        if (existingToken.getRevokedAt() != null) {
            revokeFamily(existingToken.getFamilyId());
            throw new RefreshTokenReuseException("Refresh token reuse detected", existingToken.getUser
().getId());
        }

        if (now.isAfter(existingToken.getExpiresAt())) {
            throw new RefreshTokenException("Refresh token expired");
        }

        Instant idleThreshold = existingToken.getLastUsedAt().plus(authProperties.refreshTokenIdleLifetimeDays(), ChronoUnit.DAYS);
        if (now.isAfter(idleThreshold)) {
            revokeFamily(existingToken.getFamilyId());
            throw new RefreshTokenException("Refresh token idle timeout exceeded");
        }

        UUID newId = UUID.randomUUID();
        existingToken.setRevokedAt(now);
        existingToken.setReplacedBy(newId);
        refreshTokenRepository.save(existingToken);

        return generateAndSaveTokenForExistingFamily(existingToken.getUser(), existingToken.getFamilyId(), newId, deviceName, ipAddress, userAgent);
    }

    @Transactional
    public void revokeTokenByRawHash(String rawToken) {
        String tokenHash = cryptoService.sha256Hex(rawToken);
        Instant now = Instant.now(clock);
        refreshTokenRepository.findByTokenHash(tokenHash).ifPresent(token -> {
            if (token.getRevokedAt() == null) {
                token.setRevokedAt(now);
                refreshTokenRepository.save(token);
            }
        });
    }

    @Transactional
    public void revokeFamily(UUID familyId) {
        Instant now = Instant.now(clock);
        List<RefreshToken> familyTokens = refreshTokenRepository.findByFamilyId(familyId);
        for (RefreshToken token : familyTokens) {
            if (token.getRevokedAt() == null) {
                token.setRevokedAt(now);
                refreshTokenRepository.save(token);
            }
        }
    }

    private CreatedRefreshTokenResult generateAndSaveToken(User user, UUID familyId, String deviceName, String ipAddress, String userAgent) {
        UUID id = UUID.randomUUID();
        return generateAndSaveTokenForExistingFamily(user, familyId, id, deviceName, ipAddress, userAgent);
    }

    private CreatedRefreshTokenResult generateAndSaveTokenForExistingFamily(User user, UUID familyId, UUID tokenId, String deviceName, String ipAddress, String userAgent) {
        String rawToken = cryptoService.generateRandomBase64Url(32);
        String tokenHash = cryptoService.sha256Hex(rawToken);
        Instant now = Instant.now(clock);
        Instant absoluteExpiresAt = now.plus(authProperties.refreshTokenAbsoluteLifetimeDays(), ChronoUnit.DAYS);

        RefreshToken refreshToken = new RefreshToken(
                tokenId,
                user,
                familyId,
                tokenHash,
                deviceName,
                ipAddress,
                userAgent,
                now,
                now,
                absoluteExpiresAt
        );

        refreshTokenRepository.save(refreshToken);

        return new CreatedRefreshTokenResult(rawToken, familyId, absoluteExpiresAt);
    }

    public record CreatedRefreshTokenResult(
            String rawToken,
            UUID familyId,
            Instant expiresAt
    ) {}

    public static class RefreshTokenException extends RuntimeException {
        public RefreshTokenException(String message) {
            super(message);
        }
    }

    public static class RefreshTokenReuseException extends RuntimeException {
        private final UUID userId;

        public RefreshTokenReuseException(String message, UUID userId) {
            super(message);
            this.userId = userId;
        }

        public UUID getUserId() {
            return userId;
        }
    }
}
