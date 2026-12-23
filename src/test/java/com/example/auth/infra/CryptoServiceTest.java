package com.example.auth.infra;

import com.example.auth.config.AuthProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.security.SecureRandom;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class CryptoServiceTest {

    @Mock
    private AuthProperties authProperties;

    private SecureRandom secureRandom;
    private CryptoService cryptoService;

    private final String validBase64Key32Bytes = Base64.getEncoder().encodeToString(new byte[32]);

    @BeforeEach
    void setUp() {
        secureRandom = new SecureRandom();
        when(authProperties.keyEncryptionSecret()).thenReturn(validBase64Key32Bytes);
        cryptoService = new CryptoService(authProperties, secureRandom);
        cryptoService.init();
    }

    @Test
    void initMissingKeyThrowsIllegalStateException() {
        when(authProperties.keyEncryptionSecret()).thenReturn(null);
        CryptoService service = new CryptoService(authProperties, secureRandom);
        IllegalStateException ex = assertThrows(IllegalStateException.class, service::init);
        assertEquals("AUTH_KEY_ENCRYPTION_SECRET is missing or empty", ex.getMessage());
    }

    @Test
    void initBlankKeyThrowsIllegalStateException() {
        when(authProperties.keyEncryptionSecret()).thenReturn("   ");
        CryptoService service = new CryptoService(authProperties, secureRandom);
        IllegalStateException ex = assertThrows(IllegalStateException.class, service::init);
        assertEquals("AUTH_KEY_ENCRYPTION_SECRET is missing or empty", ex.getMessage());
    }

    @Test
    void initInvalidBase64ThrowsIllegalStateException() {
        when(authProperties.keyEncryptionSecret()).thenReturn("not-valid-base64!!!");
        CryptoService service = new CryptoService(authProperties, secureRandom);
        IllegalStateException ex = assertThrows(IllegalStateException.class, service::init);
        assertTrue(ex.getMessage().contains("is not valid base64"));
    }

    @Test
    void initInvalidKeyLengthThrowsIllegalStateException() {
        String shortKey = Base64.getEncoder().encodeToString(new byte[16]);
        when(authProperties.keyEncryptionSecret()).thenReturn(shortKey);
        CryptoService service = new CryptoService(authProperties, secureRandom);
        IllegalStateException ex = assertThrows(IllegalStateException.class, service::init);
        assertTrue(ex.getMessage().contains("must decode to exactly 32 bytes"));
    }

    @Test
    void secureRandomBytesReturnsRequestedLength() {
        byte[] bytes = cryptoService.secureRandomBytes(16);
        assertNotNull(bytes);
        assertEquals(16, bytes.length);
    }

    @Test
    void generateRandomBase64UrlReturnsNonEmptyString() {
        String randomUrl = cryptoService.generateRandomBase64Url(24);
        assertNotNull(randomUrl);
        assertFalse(randomUrl.isEmpty());
        assertFalse(randomUrl.contains("+"));
        assertFalse(randomUrl.contains("/"));
        assertFalse(randomUrl.contains("="));
    }

    @Test
    void sha256HexComputesCorrectHash() {
        String hash = cryptoService.sha256Hex("test");
        assertEquals("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", hash);
    }

    @Test
    void sha256HexFailureThrowsRuntimeException() {
        // Passing null input should throw NullPointerException wrapped in RuntimeException
        RuntimeException ex = assertThrows(RuntimeException.class, () -> cryptoService.sha256Hex(null));
        assertEquals("Failed to compute SHA-256 hash", ex.getMessage());
    }

    @Test
    void constantTimeEqualsMatchingStrings() {
        assertTrue(cryptoService.constantTimeEquals("secret", "secret"));
    }

    @Test
    void constantTimeEqualsDifferentStrings() {
        assertFalse(cryptoService.constantTimeEquals("secret", "other"));
    }

    @Test
    void constantTimeEqualsNullInputs() {
        assertFalse(cryptoService.constantTimeEquals(null, "secret"));
        assertFalse(cryptoService.constantTimeEquals("secret", null));
        assertFalse(cryptoService.constantTimeEquals(null, null));
    }

    @Test
    void encryptAndDecryptRoundTrip() {
        String plaintext = "Hello, Secure World!";
        String ciphertext = cryptoService.encrypt(plaintext);

        assertNotNull(ciphertext);
        assertNotEquals(plaintext, ciphertext);

        String decrypted = cryptoService.decrypt(ciphertext);
        assertEquals(plaintext, decrypted);
    }

    @Test
    void encryptNullReturnsNull() {
        assertNull(cryptoService.encrypt(null));
    }

    @Test
    void decryptNullReturnsNull() {
        assertNull(cryptoService.decrypt(null));
    }

    @Test
    void decryptTooShortDataThrowsRuntimeException() {
        String shortData = Base64.getEncoder().encodeToString(new byte[5]);
        RuntimeException ex = assertThrows(RuntimeException.class, () -> cryptoService.decrypt(shortData));
        assertEquals("Failed to decrypt data", ex.getMessage());
    }

    @Test
    void decryptInvalidBase64ThrowsRuntimeException() {
        RuntimeException ex = assertThrows(RuntimeException.class, () -> cryptoService.decrypt("not-base64!"));
        assertEquals("Failed to decrypt data", ex.getMessage());
    }

    @Test
    void decryptTamperedCiphertextThrowsRuntimeException() {
        String plaintext = "Secret Message";
        String ciphertext = cryptoService.encrypt(plaintext);

        // Tamper with ciphertext by modifying a character
        char lastChar = ciphertext.charAt(ciphertext.length() - 1);
        char tamperedChar = (lastChar == 'A') ? 'B' : 'A';
        String tamperedCiphertext = ciphertext.substring(0, ciphertext.length() - 1) + tamperedChar;

        RuntimeException ex = assertThrows(RuntimeException.class, () -> cryptoService.decrypt(tamperedCiphertext));
        assertEquals("Failed to decrypt data", ex.getMessage());
    }

    @Test
    void decryptWithWrongKeyThrowsRuntimeException() {
        String plaintext = "Secret Message";
        String ciphertext = cryptoService.encrypt(plaintext);

        // Create another CryptoService with a different 32-byte key
        String anotherValidKey32Bytes = Base64.getEncoder().encodeToString(new byte[32]);
        // modify one byte to make it different
        byte[] differentBytes = new byte[32];
        differentBytes[0] = 1;
        String differentKeyStr = Base64.getEncoder().encodeToString(differentBytes);

        when(authProperties.keyEncryptionSecret()).thenReturn(differentKeyStr);
        CryptoService wrongCryptoService = new CryptoService(authProperties, secureRandom);
        wrongCryptoService.init();

        RuntimeException ex = assertThrows(RuntimeException.class, () -> wrongCryptoService.decrypt(ciphertext));
        assertEquals("Failed to decrypt data", ex.getMessage());
    }
}
