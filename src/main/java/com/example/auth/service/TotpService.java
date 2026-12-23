package com.example.auth.service;

import com.example.auth.infra.CryptoService;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.time.Clock;
import java.time.Instant;

@Service
public class TotpService {

    private static final String HMAC_ALGORITHM = "HmacSHA1";
    private static final int DIGITS = 6;
    private static final int STEP_SECONDS = 30;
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

    public String getOtpauthUri(String email, String secret, String issuer) {
        return String.format("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
                urlEncode(issuer),
                urlEncode(email),
                secret,
                urlEncode(issuer),
                DIGITS,
                STEP_SECONDS
        );
    }

    public boolean verifyTotp(String encryptedSecret, String code, Long lastStep) {
        if (encryptedSecret == null || code == null || code.length() != DIGITS) {
            return false;
        }

        String secretBase32 = cryptoService.decrypt(encryptedSecret);
        byte[] secretBytes = base32Decode(secretBase32);

        Instant now = Instant.now(clock);
        long currentStep = now.getEpochSecond() / STEP_SECONDS;

        long minStep = currentStep - 1;
        long maxStep = currentStep + 1;

        for (long step = minStep; step <= maxStep; step++) {
            if (lastStep != null && step <= lastStep) {
                continue;
            }

            String computedOtp = generateTotpForStep(secretBytes, step);
            if (computedOtp.equals(code) || cryptoService.constantTimeEquals(computedOtp, code)) {
                return true;
            }
        }

        return false;
    }

    public Long getCurrentStep() {
        Instant now = Instant.now(clock);
        return now.getEpochSecond() / STEP_SECONDS;
    }

    public String generateTotpForTesting(String secretBase32, Instant instant) {
        byte[] secretBytes = base32Decode(secretBase32);
        long step = instant.getEpochSecond() / STEP_SECONDS;
        return generateTotpForStep(secretBytes, step);
    }

    private String generateTotpForStep(byte[] secretBytes, long step) {
        try {
            byte[] data = ByteBuffer.allocate(8).putLong(step).array();

            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secretBytes, HMAC_ALGORITHM));
            byte[] hash = mac.doFinal(data);

            int offset = hash[hash.length - 1] & 0x0f;
            int binary =
                    ((hash[offset] & 0x7f) << 24) |
                            ((hash[offset + 1] & 0xff) << 16) |
                            ((hash[offset + 2] & 0xff) << 8) |
                            (hash[offset + 3] & 0xff);

            int otp = binary % (int) Math.pow(10, DIGITS);
            return String.format("%0" + DIGITS + "d", otp);
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate TOTP code", e);
        }
    }

    private String base32Encode(byte[] data) {
        final char[] digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();
        if (data == null || data.length == 0) {
            return "";
        }

        StringBuilder out = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;

        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xff);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                out.append(digits[(buffer >> (bitsLeft - 5)) & 0x1f]);
                bitsLeft -= 5;
            }
        }

        if (bitsLeft > 0) {
            out.append(digits[(buffer << (5 - bitsLeft)) & 0x1f]);
        }

        return out.toString();
    }

    private byte[] base32Decode(String base32) {
        if (base32 == null || base32.isEmpty()) {
            return new byte[0];
        }

        String cleanInput = base32.toUpperCase().replaceAll("[^A-Z2-7]", "");
        int outputLength = cleanInput.length() * 5 / 8;
        byte[] output = new byte[outputLength];

        int buffer = 0;
        int bitsLeft = 0;
        int index = 0;

        for (char c : cleanInput.toCharArray()) {
            int val;
            if (c >= 'A' && c <= 'Z') {
                val = c - 'A';
            } else if (c >= '2' && c <= '7') {
                val = c - '2' + 26;
            } else {
                continue;
            }

            buffer = (buffer << 5) | val;
            bitsLeft += 5;

            if (bitsLeft >= 8) {
                output[index++] = (byte) ((buffer >> (bitsLeft - 8)) & 0xff);
                bitsLeft -= 8;
            }
        }

        return output;
    }

    private String urlEncode(String value) {
        try {
            return java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            return value;
        }
    }
}
