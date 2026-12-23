package com.example.auth.exception;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import static org.junit.jupiter.api.Assertions.*;

class ApiExceptionTest {

    @Test
    void testApiExceptionInitializationAndGetters() {
        HttpStatus status = HttpStatus.BAD_REQUEST;
        String code = "INVALID_REQUEST";
        String message = "The request was invalid.";

        ApiException exception = new ApiException(status, code, message);

        assertEquals(status, exception.getStatus());
        assertEquals(code, exception.getCode());
        assertEquals(message, exception.getMessage());
        assertEquals(message, exception.getLocalizedMessage());
    }

    @Test
    void testApiExceptionAsRuntimeException() {
        HttpStatus status = HttpStatus.UNAUTHORIZED;
        String code = "UNAUTHORIZED";
        String message = "Authentication failed.";

        ApiException exception = new ApiException(status, code, message);

        assertInstanceOf(RuntimeException.class, exception);
        assertEquals(message, exception.getMessage());
    }
}
