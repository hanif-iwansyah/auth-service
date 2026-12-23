package com.example.auth.service;

import com.example.auth.exception.ApiException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.util.Set;

@Service
public class PasswordPolicy {

    private static final Set<String> COMMON_PASSWORDS = Set.of(
            "password12345", "password123456", "1234567890123", "12345678901234", "qwertyuiopasdf",
            "letmein1234567", "welcome123456", "admin123456789", "iloveyou123456", "monkey1234567",
            "dragon1234567", "football12345", "baseball12345", "master12345678", "shadow12345678",
            "sunshine123456", "princess123456", "trustno1123456", "superman123456", "computer123456",
            "changeme123456", "secret12345678", "admin12345678", "welcome12345", "password1234567"
    );

    public void validate(String password, String email) {
        if (password == null || password.length() < 12 || password.length() > 128) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "WEAK_PASSWORD",
                    "Password must be between 12 and 128 characters long."
            );
        }

        if (COMMON_PASSWORDS.contains(password.toLowerCase())) {
            throw new ApiException(
                    HttpStatus.BAD_REQUEST,
                    "WEAK_PASSWORD",
                    "Password is too common and insecure."
            );
        }

        if (email != null && !email.isBlank()) {
            String trimmedEmail = email.trim().toLowerCase();
            if (password.equals(trimmedEmail)) {
                throw new ApiException(
                        HttpStatus.BAD_REQUEST,
                        "WEAK_PASSWORD",
                        "Password cannot be equal to your email address."
                );
            }

            int atIndex = trimmedEmail.indexOf('@');
            if (atIndex > 0) {
                String localPart = trimmedEmail.substring(0, atIndex);
                if (!localPart.isBlank() && password.toLowerCase().contains(localPart.toLowerCase())) {
                    throw new ApiException(
                            HttpStatus.BAD_REQUEST,
                            "WEAK_PASSWORD",
                            "Password cannot contain your email local part."
                    );
                }
            }
        }
    }
}
