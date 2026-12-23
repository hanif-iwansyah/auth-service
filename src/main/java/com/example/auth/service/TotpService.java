package com.example.auth.service;

import com.example.auth.infra.CryptoService;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;

@Service
public class TotpService {

    private static final String HMAC_ALGORITHM = "HmacSHA1";
    private static final int DIGITS = 6;
    private static final int TIME_STEP_SECONDS = 30;
    private static final int SECRET_BYTE_LENGTH = 20; // 160 bits

    private final CryptoService cryptoService;
    private final Clock clock;

    public TotpService(CryptoService cryptoService, Clock clock) {
        this.cryptoService = cryptoService;
        this.clock = clock;
    }

    public String generateNewSecret() {
        byte[] secretBytes = cryptoService.secureRandomBytes(SECRET_BYTE_LENGTH);
        return base32Encode(secretBytes);
    }

    public String getOtpauthUri(String email, String secret) {
        String issuer = "AuthService";
        String encodedEmail = email != null ? email.replace(":", "").replace("@", "%40") : "user";
        return String.format("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
                issuer, encodedEmail, secret, issuer, DIGITS, TIME_STEP_SECONDS);
    }

    public boolean verifyTotp(String encryptedSecret, String code, Long lastStep) {
        if (encryptedSecret == null || code == null || code.length() != DIGITS) {
            return false;
        }

        String secretBase32 = cryptoService.decrypt(encryptedSecret);
        byte[] secretBytes = base32Decode(secretBase32);

        long currentTimestamp = Instant.now(clock).getEpochSecond();
        long currentStep = currentTimestamp / TIME_STEP_SECONDS;

        // RFC 6238: accept previous, current, and next step (step-1, step, step+1)
        long[] stepsToTest = {currentStep - 1, currentStep, currentStep + 1};

        for (long step : stepsToTest) {
            if (lastStep != null && step <= lastStep) {
                continue; // Replay protection: code step must be strictly greater than mfa_last_step
            }

            String generatedCode = generateTotpCode(secretBytes, step);
            if (cryptoService.constantTimeEquals(generatedCode, code)) {
                return true;
            }
        }

        return false;
    }

    public Long getMatchingStep(String encryptedSecret, String code) {
        if (encryptedSecret == null || code == null || code.length() != DIGITS) {
            return null;
        }

        String secretBase32 = cryptoService.decrypt(encryptedSecret);
        byte[] secretBytes = base32Decode(secretBase32);

        long currentTimestamp = Instant.now(clock).getEpochSecond();
        long currentStep = currentTimestamp / TIME_STEP_SECONDS;

        long[] stepsToTest = {currentStep - 1, currentStep, currentStep + 1};

        for (long step : stepsToTest) {
            String generatedCode = generateTotpCode(secretBytes, step);
            if (cryptoService.constantTimeEquals(generatedCode, code)) {
                return step;
            }
        }

        return null;
    }

    public List<String> generateRecoveryCodes() {
        List<String> codes = new java.util.ArrayList<>(10);
        for (int i = 0; i < 10; i++) {
            codes.add(cryptoService.generateRandomBase64Url(7).substring(0, 10));
        }
        return codes;
    }

    private String generateTotpCode(byte[] secret, long step) {
        try {
            byte[] data = ByteBuffer.allocate(8).putLong(step).array();
            SecretKeySpec signKey = new SecretKeySpec(secret, HMAC_ALGORITHM);
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(signKey);
            byte[] hash = mac.doFinal(data);

            int offset = hash[hash.length - 1] & 0x0f;
            int binary = ((hash[offset] & 0x7f) << 24) |
                    ((hash[offset + 1] & 0xff) << 16) |
                    ((hash[offset + 2] & 0xff) << 8) |
                    (hash[offset + 3] & 0xff);

            int otp = binary % (int) Math.pow(10, DIGITS);
            return String.format("%0" + DIGITS + "d", otp);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException("Failed to generate TOTP code", e);
        }
    }

    private String base32Encode(byte[] data) {
        final char[] alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();
        StringBuilder out = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xff);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                out.append(alphabet[(buffer >>> (bitsLeft - 5)) & 31]);
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0) {
            out.append(alphabet[(buffer << (5 - bitsLeft)) & 31]);
        }
        return out.toString();
    }

    private byte[] base32Decode(String base32) {
        final String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        String cleanInput = base32.toUpperCase().replaceAll("=", "");
        int outLength = cleanInput.length() * 5 / 8;
        byte[] out = new byte[outLength];
        int buffer = 0;
        int bitsLeft = 0;
        int index = 0;
        for (char c : cleanInput.toCharArray()) {
            int val = alphabet.indexOf(c);
            if (val < 0) {
                throw new IllegalArgumentException("Invalid Base32 character: " + c);
            }
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                out[index++] = (byte) (buffer >>> (bitsLeft - 8));
                bitsLeft -= 8;
            }
        }
        return out;
    }
}
