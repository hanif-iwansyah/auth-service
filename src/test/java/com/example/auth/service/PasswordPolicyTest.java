package com.example.auth.service;

import com.example.auth.exception.ApiException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import static org.junit.jupiter.api.Assertions.*;

class PasswordPolicyTest {

    private PasswordPolicy passwordPolicy;

    @BeforeEach
    void setUp() {
        passwordPolicy = new PasswordPolicy();
    }

    @Test
    void validateValidPasswordAndEmailSuccess() {
        assertDoesNotThrow(() -> passwordPolicy.validate("ValidPassword123!", "user@example.com"));
    }

    @Test
    void validateNullPasswordThrowsApiException() {
        ApiException ex = assertThrows(ApiException.class, () -> passwordPolicy.validate(null, "user@example.com"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("WEAK_PASSWORD", ex.getCode());
        assertEquals("Password must be between 12 and 128 characters long.", ex.getMessage());
    }

    @Test
    void validateTooShortPasswordThrowsApiException() {
        ApiException ex = assertThrows(ApiException.class, () -> passwordPolicy.validate("Short1!", "user@example.com"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("WEAK_PASSWORD", ex.getCode());
        assertEquals("Password must be between 12 and 128 characters long.", ex.getMessage());
    }

    @Test
    void validateTooLongPasswordThrowsApiException() {
        String longPassword = "a".repeat(129);
        ApiException ex = assertThrows(ApiException.class, () -> passwordPolicy.validate(longPassword, "user@example.com"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("WEAK_PASSWORD", ex.getCode());
        assertEquals("Password must be between 12 and 128 characters long.", ex.getMessage());
    }

    @Test
    void validatePasswordEqualsEmailThrowsApiException() {
        String email = "test@example.com";
        ApiException ex = assertThrows(ApiException.class, () -> passwordPolicy.validate(email, email));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("WEAK_PASSWORD", ex.getCode());
        assertEquals("Password cannot be equal to your email address.", ex.getMessage());
    }

    @Test
    void validatePasswordEqualsEmailCaseInsensitiveAndTrimmedThrowsApiException() {
        String email = "  Test@Example.com  ";
        ApiException ex = assertThrows(ApiException.class, () -> passwordPolicy.validate("test@example.com", email));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("WEAK_PASSWORD", ex.getCode());
        assertEquals("Password cannot be equal to your email address.", ex.getMessage());
    }

    @Test
    void validatePasswordContainsEmailLocalPartThrowsApiException() {
        String email = "john.doe@example.com";
        ApiException ex = assertThrows(ApiException.class, () -> passwordPolicy.validate("john.doe12345678", email));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("WEAK_PASSWORD", ex.getCode());
        assertEquals("Password cannot contain your email local part.", ex.getMessage());
    }

    @Test
    void validatePasswordContainsEmailLocalPartCaseInsensitiveThrowsApiException() {
        String email = "JohnDoe@example.com";
        ApiException ex = assertThrows(ApiException.class, () -> passwordPolicy.validate("MYPASSWORDJOHNDOE123", email));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("WEAK_PASSWORD", ex.getCode());
        assertEquals("Password cannot contain your email local part.", ex.getMessage());
    }

    @Test
    void validateCommonPasswordThrowsApiException() {
        ApiException ex = assertThrows(ApiException.class, () -> passwordPolicy.validate("password123456", "user@example.com"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("WEAK_PASSWORD", ex.getCode());
        assertEquals("Password is too common and insecure.", ex.getMessage());
    }

    @Test
    void validateCommonPasswordCaseInsensitiveThrowsApiException() {
        ApiException ex = assertThrows(ApiException.class, () -> passwordPolicy.validate("PASSWORD123456", "user@example.com"));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        assertEquals("WEAK_PASSWORD", ex.getCode());
        assertEquals("Password is too common and insecure.", ex.getMessage());
    }

    @Test
    void validateNullOrBlankEmailSkipsEmailChecksSuccess() {
        assertDoesNotThrow(() -> passwordPolicy.validate("UniqueStrongPassword123!", null));
        assertDoesNotThrow(() -> passwordPolicy.validate("UniqueStrongPassword123!", "   "));
    }
}
