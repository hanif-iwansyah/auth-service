package com.example.auth.infra;

import com.example.auth.config.AuthProperties;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

@Service
public class CryptoService {

    private static final String AES_ALGORITHM = "AES/GCM/NoPadding";
    private static final int GCM_TAG_LENGTH_BIT = 128;
    private static final int GCM_IV_LENGTH_BYTE = 12;

    private final AuthProperties authProperties;
    private final SecureRandom secureRandom;
    private SecretKey masterKey;

    public CryptoService(AuthProperties authProperties, SecureRandom secureRandom) {
        this.authProperties = authProperties;
        this.secureRandom = secureRandom;
    }

    @PostConstruct
    public void init() {
        String secretEnv = authProperties.keyEncryptionSecret();
        if (secretEnv == null || secretEnv.isBlank()) {
            throw new IllegalStateException("AUTH_KEY_ENCRYPTION_SECRET is missing or empty");
        }
        byte[] decodedKey;
        try {
            decodedKey = Base64.getDecoder().decode(secretEnv);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("AUTH_KEY_ENCRYPTION_SECRET is not valid base64", e);
        }
        if (decodedKey.length != 32) {
            throw new IllegalStateException("AUTH_KEY_ENCRYPTION_SECRET must decode to exactly 32 bytes (256 bits), got " + decodedKey.length);
        }
        this.masterKey = new SecretKeySpec(decodedKey, "AES");
    }

    public byte[] secureRandomBytes(int length) {
        byte[] bytes = new byte[length];
        secureRandom.nextBytes(bytes);
        return bytes;
    }

    public String generateRandomBase64Url(int byteLength) {
        byte[] bytes = secureRandomBytes(byteLength);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hexString = new StringBuilder(2 * hash.length);
            for (byte b : hash) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) {
                    hexString.append('0');
                }
                hexString.append(hex);
            }
            return hexString.toString();
        } catch (Exception e) {
            throw new RuntimeException("Failed to compute SHA-256 hash", e);
        }
    }

    public boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    public String encrypt(String plaintext) {
        if (plaintext == null) {
            return null;
        }
        try {
            byte[] iv = new byte[GCM_IV_LENGTH_BYTE];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BIT, iv);
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, parameterSpec);

            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            byte[] combined = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);

            return Base64.getEncoder().encodeToString(combined);
        } catch (Exception e) {
            throw new RuntimeException("Failed to encrypt data", e);
        }
    }

    public String decrypt(String encryptedData) {
        if (encryptedData == null) {
            return null;
        }
        try {
            byte[] combined = Base64.getDecoder().decode(encryptedData);
            if (combined.length < GCM_IV_LENGTH_BYTE) {
                throw new IllegalArgumentException("Encrypted data is too short");
            }

            byte[] iv = new byte[GCM_IV_LENGTH_BYTE];
            System.arraycopy(combined, 0, iv, 0, GCM_IV_LENGTH_BYTE);

            int ciphertextLength = combined.length - GCM_IV_LENGTH_BYTE;
            byte[] ciphertext = new byte[ciphertextLength];
            System.arraycopy(combined, GCM_IV_LENGTH_BYTE, ciphertext, 0, ciphertextLength);

            Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BIT, iv);
            cipher.init(Cipher.DECRYPT_MODE, masterKey, parameterSpec);

            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("Failed to decrypt data", e);
        }
    }
}
