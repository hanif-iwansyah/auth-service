package com.example.auth.service;

import com.example.auth.domain.Enums;
import com.example.auth.domain.MfaRecoveryCode;
import com.example.auth.domain.User;
import com.example.auth.infra.CryptoService;
import com.example.auth.infra.RedisService;
import com.example.auth.repository.MfaRecoveryCodeRepository;
import com.example.auth.repository.UserRepository;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class MfaService {

    private final UserRepository userRepository;
    private final MfaRecoveryCodeRepository mfaRecoveryCodeRepository;
    private final TotpService totpService;
    private final CryptoService cryptoService;
    private final RedisService redisService;

    public MfaService(UserRepository userRepository,
                      MfaRecoveryCodeRepository mfaRecoveryCodeRepository,
                      TotpService totpService,
                      CryptoService cryptoService,
                      RedisService redisService) {
        this.userRepository = userRepository;
        this.mfaRecoveryCodeRepository = mfaRecoveryCodeRepository;
        this.totpService = totpService;
        this.cryptoService = cryptoService;
        this.redisService = redisService;
    }

    @Transactional
    public EnrollResult enroll(User user) {
        if (user.isMfaEnabled()) {
            throw new MfaException("MFA is already enabled", "MFA_ALREADY_ENABLED");
        }

        String secretBase32 = totpService.generateNewSecret();
        String encryptedSecret = cryptoService.encrypt(secretBase32);

        user.setMfaSecretEnc(encryptedSecret);
        userRepository.save(user);

        String otpauthUri = totpService.getOtpauthUri(user.getEmail(), secretBase32);
        return new EnrollResult(secretBase32, otpauthUri);
    }

    @Transactional
    public List<String> confirmEnrollment(User user, String code) {
        if (user.isMfaEnabled()) {
            throw new MfaException("MFA is already enabled", "MFA_ALREADY_ENABLED");
        }
        if (user.getMfaSecretEnc() == null) {
            throw new MfaException("MFA enrollment not initiated", "INVALID_MFA_CODE");
        }

        Long matchingStep = totpService.getMatchingStep(user.getMfaSecretEnc(), code);
        if (matchingStep == null) {
            throw new MfaException("Invalid MFA code", "INVALID_MFA_CODE");
        }

        user.setMfaEnabled(true);
        user.setMfaLastStep(matchingStep);
        userRepository.save(user);

        mfaRecoveryCodeRepository.deleteAllByUserId(user.getId());

        List<String> rawRecoveryCodes = totpService.generateRecoveryCodes();
        for (String rawCode : rawRecoveryCodes) {
            String codeHash = cryptoService.sha256Hex(rawCode);
            MfaRecoveryCode recoveryCode = new MfaRecoveryCode(
                    UUID.randomUUID(),
                    user,
                    codeHash
            );
            mfaRecoveryCodeRepository.save(recoveryCode);
        }

        return rawRecoveryCodes;
    }

    @Transactional
    public void disableMfa(User user, String password, String code) {
        if (!user.isMfaEnabled()) {
            throw new MfaException("MFA is not enabled", "INVALID_CREDENTIALS");
        }

        org.springframework.security.crypto.password.PasswordEncoder encoder =
                new Argon2PasswordEncoder(16, 32, 1, 19456, 2);
        if (!encoder.matches(password, user.getPasswordHash())) {
            throw new MfaException("Invalid credentials", "INVALID_CREDENTIALS");
        }

        boolean verified = verifyTotpOrRecoveryCodeInternal(user, code, false);
        if (!verified) {
            throw new MfaException("Invalid MFA code", "INVALID_MFA_CODE");
        }

        user.setMfaEnabled(false);
        user.setMfaSecretEnc(null);
        user.setMfaLastStep(null);
        userRepository.save(user);

        mfaRecoveryCodeRepository.deleteAllByUserId(user.getId());
    }

    @Transactional
    public boolean verifyTotpOrRecoveryCode(User user, String code) {
        return verifyTotpOrRecoveryCodeInternal(user, code, true);
    }

    private boolean verifyTotpOrRecoveryCodeInternal(User user, String code, boolean persistStep) {
        if (code == null || code.isBlank()) {
            return false;
        }

        if (code.length() == 6 && user.getMfaSecretEnc() != null) {
            Long matchingStep = totpService.getMatchingStep(user.getMfaSecretEnc(), code);
            if (matchingStep != null) {
                if (user.getMfaLastStep() != null && matchingStep <= user.getMfaLastStep()) {
                    return false;
                }
                if (persistStep) {
                    user.setMfaLastStep(matchingStep);
                    userRepository.save(user);
                }
                return true;
            }
        }

        String codeHash = cryptoService.sha256Hex(code);
        Optional<MfaRecoveryCode> recoveryCodeOpt = mfaRecoveryCodeRepository.findByUserIdAndCodeHash(user.getId(), codeHash);
        if (recoveryCodeOpt.isPresent()) {
            MfaRecoveryCode recoveryCode = recoveryCodeOpt.get();
            if (recoveryCode.getUsedAt() == null) {
                if (persistStep) {
                    recoveryCode.setUsedAt(Instant.now());
                    mfaRecoveryCodeRepository.save(recoveryCode);
                }
                return true;
            }
        }

        return false;
    }

    public String createMfaChallenge(UUID userId) {
        String rawMfaToken = cryptoService.generateRandomBase64Url(32);
        String tokenHash = cryptoService.sha256Hex(rawMfaToken);
        String redisKey = "mfa:" + tokenHash;

        redisService.set(redisKey, userId.toString(), Duration.ofMinutes(5));
        return rawMfaToken;
    }

    public UUID validateAndConsumeMfaChallenge(String mfaToken, String code) {
        if (mfaToken == null || mfaToken.isBlank()) {
            throw new MfaException("Invalid MFA token", "INVALID_MFA_CODE");
        }

        String tokenHash = cryptoService.sha256Hex(mfaToken);
        String redisKey = "mfa:" + tokenHash;
        String attemptKey = "mfa:attempts:" + tokenHash;

        if (!redisService.hasKey(redisKey)) {
            throw new MfaException("MFA session expired or invalid", "INVALID_MFA_CODE");
        }

        long attempts = redisService.incrementAndExpire(attemptKey, Duration.ofMinutes(5));
        if (attempts > 5) {
            redisService.delete(redisKey);
            redisService.delete(attemptKey);
            throw new MfaException("Too many failed MFA attempts", "RATE_LIMITED");
        }

        String userIdStr = redisService.get(redisKey);
        if (userIdStr == null) {
            throw new MfaException("MFA session expired or invalid", "INVALID_MFA_CODE");
        }

        UUID userId = UUID.fromString(userIdStr);
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new MfaException("User not found", "INVALID_MFA_CODE"));

        boolean verified = verifyTotpOrRecoveryCode(user, code);
        if (!verified) {
            throw new MfaException("Invalid MFA code", "INVALID_MFA_CODE");
        }

        redisService.delete(redisKey);
        redisService.delete(attemptKey);

        return userId;
    }

    public record EnrollResult(
            String secret,
            String otpauthUri
    ) {}

    public static class MfaException extends RuntimeException {
        private final String code;

        public MfaException(String message, String code) {
            super(message);
            this.code = code;
        }

        String getCode() {
            return code;
        }
    }
}
