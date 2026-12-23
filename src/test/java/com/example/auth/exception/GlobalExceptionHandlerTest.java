package com.example.auth.exception;

import com.example.auth.dto.Dtos;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.BindingResult;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class GlobalExceptionHandlerTest {

    private GlobalExceptionHandler exceptionHandler;

    @BeforeEach
    void setUp() {
        exceptionHandler = new GlobalExceptionHandler();
    }

    @Test
    void handleApiException() {
        ApiException ex = new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Bad credentials");
        ResponseEntity<Dtos.ErrorResponse> response = exceptionHandler.handleApiException(ex);

        assertEquals(HttpStatus.UNAUTHORIZED, response.getStatusCode());
        assertNotNull(response.getBody());
        assertEquals("INVALID_CREDENTIALS", response.getBody().code());
        assertEquals("Bad credentials", response.getBody().message());
    }

    @Test
    void handleMethodArgumentNotValidWithFieldError() {
        MethodArgumentNotValidException ex = mock(MethodArgumentNotValidException.class);
        BindingResult bindingResult = mock(BindingResult.class);
        FieldError fieldError = new FieldError("objectName", "email", "must be a well-formed email address");

        when(ex.getBindingResult()).thenReturn(bindingResult);
        when(bindingResult.getFieldError()).thenReturn(fieldError);

        ResponseEntity<Object> response = exceptionHandler.handleMethodArgumentNotValid(
                ex, null, HttpStatus.BAD_REQUEST, null);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertNotNull(response.getBody());
        assertTrue(response.getBody() instanceof Dtos.ErrorResponse);
        Dtos.ErrorResponse errorResponse = (Dtos.ErrorResponse) response.getBody();
        assertEquals("VALIDATION_ERROR", errorResponse.code());
        assertEquals("email: must be a well-formed email address", errorResponse.message());
    }

    @Test
    void handleMethodArgumentNotValidWithoutFieldError() {
        MethodArgumentNotValidException ex = mock(MethodArgumentNotValidException.class);
        BindingResult bindingResult = mock(BindingResult.class);

        when(ex.getBindingResult()).thenReturn(bindingResult);
        when(bindingResult.getFieldError()).thenReturn(null);

        ResponseEntity<Object> response = exceptionHandler.handleMethodArgumentNotValid(
                ex, null, HttpStatus.BAD_REQUEST, null);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertNotNull(response.getBody());
        assertTrue(response.getBody() instanceof Dtos.ErrorResponse);
        Dtos.ErrorResponse errorResponse = (Dtos.ErrorResponse) response.getBody();
        assertEquals("VALIDATION_ERROR", errorResponse.code());
        assertEquals("Validation error", errorResponse.message());
    }

    @Test
    void handleAllUncaughtException() {
        Exception ex = new RuntimeException("Unexpected error");
        ResponseEntity<Dtos.ErrorResponse> response = exceptionHandler.handleAllUncaughtException(ex);

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, response.getStatusCode());
        assertNotNull(response.getBody());
        assertEquals("INTERNAL_SERVER_ERROR", response.getBody().code());
        assertEquals("An unexpected error occurred", response.getBody().message());
    }
}
