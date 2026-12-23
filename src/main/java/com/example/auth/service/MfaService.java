package com.example.auth.service;

import com.example.auth.domain.Enums;
import com.example.auth.domain.MfaRecoveryCode;
import com.example.auth.domain.User;
import com.example.auth.exception.ApiException;
import com.example.auth.infra.CryptoService;
import com.example.auth.repository.MfaRecoveryCodeRepository;
import com.example.auth.repository.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class MfaService {

    private final UserRepository userRepository;
    private final MfaRecoveryCodeRepository mfaRecoveryCodeRepository;
    private final TotpService totpService;
    private final CryptoService cryptoService;
    private final Clock clock;

    private static final String RECOVERY_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final int RECOVERY_CODE_LENGTH = 10;
    private static final int RECOVERY_CODE_COUNT = 10;

    public MfaService(UserRepository userRepository,
                      MfaRecoveryCodeRepository mfaRecoveryCodeRepository,
                      TotpService totpService,
                      CryptoService cryptoService,
                      Clock clock) {
        this.userRepository = userRepository;
        this.mfaRecoveryCodeRepository = mfaRecoveryCodeRepository;
        this.totpService = totpService;
        this.cryptoService = cryptoService;
        this.clock = clock;
    }

    @Transactional
    public EnrollmentResult enroll(UUID userId, String issuer) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found"));

        if (user.isMfaEnabled()) {
            throw new ApiException(HttpStatus.CONFLICT, "MFA_ALREADY_ENABLED", "MFA is already enabled for this account");
        }

        String secretPlain = totpService.generateNewSecret();
        String encryptedSecret = cryptoService.encrypt(secretPlain);
        user.setMfaSecretEnc(encryptedSecret);
        userRepository.save(user);

        String otpauthUri = totpService.getOtpauthUri(user.getEmail(), secretPlain, issuer);
        return new EnrollmentResult(secretPlain, otpauthUri);
    }

    @Transactional
    public List<String> confirmEnrollment(UUID userId, String code) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found"));

        if (user.isMfaEnabled()) {
            throw new ApiException(HttpStatus.CONFLICT, "MFA_ALREADY_ENABLED", "MFA is already enabled");
        }

        if (user.getMfaSecretEnc() == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_MFA_CODE", "MFA enrollment not initiated");
        }

        boolean valid = totpService.verifyTotp(user.getMfaSecretEnc(), code, user.getMfaLastStep());
        if (!valid) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_MFA_CODE", "Invalid TOTP code");
        }

        long currentStep = totpService.getCurrentStep();
        user.setMfaLastStep(currentStep);
        user.setMfaEnabled(true);
        userRepository.save(user);

        mfaRecoveryCodeRepository.deleteAllByUserId(user.getId());

        List<String> rawRecoveryCodes = new ArrayList<>();
        List<MfaRecoveryCode> recoveryCodeEntities = new ArrayList<>();

        for (int i = 0; i < RECOVERY_CODE_COUNT; i++) {
            String rawCode = generateRandomRecoveryCode();
            rawRecoveryCodes.add(rawCode);
            String codeHash = cryptoService.sha256Hex(rawCode);

            MfaRecoveryCode recoveryCodeEntity = new MfaRecoveryCode(
                    UUID.randomUUID(),
                    user,
                    codeHash
            );
            recoveryCodeEntities.add(recoveryCodeEntity);
        }

        mfaRecoveryCodeRepository.saveAll(recoveryCodeEntities);
        return rawRecoveryCodes;
    }

    @Transactional
    public void verifyMfaCodeOrRecoveryCode(User user, String code) {
        if (!user.isMfaEnabled()) {
            return;
        }

        if (code == null || code.isBlank()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_MFA_CODE", "MFA code is required");
        }

        if (code.length() == 6 && code.matches("\\d{6}")) {
            boolean validTotp = totpService.verifyTotp(user.getMfaSecretEnc(), code, user.getMfaLastStep());
            if (validTotp) {
                long currentStep = totpService.getCurrentStep();
                user.setMfaLastStep(currentStep);
                userRepository.save(user);
                return;
            }
        }

        String codeHash = cryptoService.sha256Hex(code.trim());
        Optional<MfaRecoveryCode> recoveryCodeOpt = mfaRecoveryCodeRepository.findByUserIdAndCodeHash(user.getId(), codeHash);
        if (recoveryCodeOpt.isPresent()) {
            MfaRecoveryCode recoveryCode = recoveryCodeOpt.get();
            if (recoveryCode.getUsedAt() == null) {
                recoveryCode.setUsedAt(Instant.now(clock));
                mfaRecoveryCodeRepository.save(recoveryCode);
                return;
            }
        }

        throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_MFA_CODE", "Invalid MFA code or recovery code");
    }

    @Transactional
    public void disable(UUID userId, String password, String code) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found"));

        if (!user.isMfaEnabled()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "MFA_NOT_ENABLED", "MFA is not enabled");
        }

        org.springframework.security.crypto.argon2.Argon2PasswordEncoder passwordEncoder =
                org.springframework.security.crypto.argon2.Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();

        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid credentials");
        }

        verifyMfaCodeOrRecoveryCode(user, code);

        user.setMfaEnabled(false);
        user.setMfaSecretEnc(null);
        user.setMfaLastStep(null);
        userRepository.save(user);

        mfaRecoveryCodeRepository.deleteAllByUserId(user.getId());
    }

    private String generateRandomRecoveryCode() {
        char[] chars = RECOVERY_CODE_ALPHABET.toCharArray();
        byte[] randomBytes = cryptoService.secureRandomBytes(RECOVERY_CODE_LENGTH);
        StringBuilder sb = new StringBuilder(RECOVERY_CODE_LENGTH);
        for (int i = 0; i < RECOVERY_CODE_LENGTH; i++) {
            int index = (randomBytes[i] & 0xFF) % chars.length;
            sb.append(chars[index]);
        }
        return sb.toString();
    }

    public record EnrollmentResult(
            String secret,
            String otpauthUri
    ) {}
}
