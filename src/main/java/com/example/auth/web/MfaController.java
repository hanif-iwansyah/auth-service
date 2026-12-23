package com.example.auth.web;

import com.example.auth.domain.User;
import com.example.auth.dto.Dtos;
import com.example.auth.repository.UserRepository;
import com.example.auth.service.AuthService;
import com.example.auth.service.JwtTokenService;
import com.example.auth.service.MfaService;
import com.example.auth.service.RefreshTokenService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/auth/mfa")
public class MfaController {

    private final MfaService mfaService;
    private final AuthService authService;
    private final UserRepository userRepository;
    private final RefreshTokenService refreshTokenService;
    private final JwtTokenService jwtTokenService;

    public MfaController(MfaService mfaService,
                         AuthService authService,
                         UserRepository userRepository,
                         RefreshTokenService refreshTokenService,
                         JwtTokenService jwtTokenService) {
        this.mfaService = mfaService;
        this.authService = authService;
        this.userRepository = userRepository;
        this.refreshTokenService = refreshTokenService;
        this.jwtTokenService = jwtTokenService;
    }

    @PostMapping("/enroll")
    public ResponseEntity<Dtos.MfaEnrollResponse> enroll(
            Authentication authentication) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        UUID userId = UUID.fromString(jwt.getSubject());

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new com.example.auth.exception.ApiException(
                        HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "User not found"
                ));

        MfaService.EnrollResult result = mfaService.enroll(user);

        Dtos.MfaEnrollResponse response = new Dtos.MfaEnrollResponse(
                result.secret(),
                result.otpauthUri()
        );

        return ResponseEntity.status(HttpStatus.OK)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(response);
    }

    @PostMapping("/confirm")
    public ResponseEntity<Dtos.MfaConfirmResponse> confirm(
            @Valid @RequestBody Dtos.MfaConfirmRequest request,
            Authentication authentication) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        UUID userId = UUID.fromString(jwt.getSubject());

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new com.example.auth.exception.ApiException(
                        HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "User not found"
                ));

        List<String> recoveryCodes = mfaService.confirmEnrollment(user, request.code());

        Dtos.MfaConfirmResponse response = new Dtos.MfaConfirmResponse(recoveryCodes);

        return ResponseEntity.status(HttpStatus.OK)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(response);
    }

    @PostMapping("/verify")
    public ResponseEntity<Dtos.TokenResponse> verify(
            @Valid @RequestBody Dtos.MfaVerifyRequest request,
            HttpServletRequest servletRequest) {
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        UUID userId = mfaService.validateAndConsumeMfaChallenge(request.mfaToken(), request.code());

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new com.example.auth.exception.ApiException(
                        HttpStatus.UNAUTHORIZED, "INVALID_MFA_CODE", "Invalid MFA code"
                ));

        RefreshTokenService.CreatedRefreshTokenResult tokenResult = refreshTokenService.createRefreshToken(
                user, null, ipAddress, userAgent
        );

        Set<String> roleNames = user.getRoles().stream()
                .map(Enum::name)
                .collect(Collectors.toSet());

        List<String> amr = List.of("pwd", "otp");
        JwtTokenService.IssuedAccessToken accessToken = jwtTokenService.generateAccessToken(
                user.getId(),
                tokenResult.familyId(),
                roleNames,
                amr,
                user.getPasswordChangedAt()
        );

        Dtos.TokenResponse response = new Dtos.TokenResponse(
                accessToken.accessToken(),
                tokenResult.rawToken(),
                "Bearer",
                accessToken.expiresIn()
        );

        return ResponseEntity.status(HttpStatus.OK)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(response);
    }

    @PostMapping("/disable")
    public ResponseEntity<Void> disable(
            @Valid @RequestBody Dtos.MfaDisableRequest request,
            Authentication authentication) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        UUID userId = UUID.fromString(jwt.getSubject());

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new com.example.auth.exception.ApiException(
                        HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "User not found"
                ));

        try {
            mfaService.disableMfa(user, request.password(), request.code());
        } catch (MfaService.MfaException ex) {
            HttpStatus status = ex.getMessage().contains("credentials") ? HttpStatus.UNAUTHORIZED : HttpStatus.BAD_REQUEST;
            String errorCode = ex.getMessage().contains("credentials") ? "INVALID_CREDENTIALS" : "INVALID_MFA_CODE";
            throw new com.example.auth.exception.ApiException(status, errorCode, ex.getMessage());
        }

        return ResponseEntity.noContent()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }
}
