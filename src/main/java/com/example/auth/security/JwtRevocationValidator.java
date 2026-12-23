package com.example.auth.security;

import com.example.auth.infra.RedisService;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.UUID;

@Component
public class JwtRevocationValidator implements OAuth2TokenValidator<Jwt> {

    private final RedisService redisService;

    public JwtRevocationValidator(RedisService redisService) {
        this.redisService = redisService;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        String jti = jwt.getClaimAsString("jti");
        if (jti != null && !jti.isBlank()) {
            String revokedKey = "revoked:jti:" + jti;
            if (redisService.hasKey(revokedKey)) {
                OAuth2Error error = new OAuth2Error(
                        "INVALID_TOKEN",
                        "Access token has been revoked",
                        null
                );
                return OAuth2TokenValidatorResult.failure(error);
            }
        }

        String sub = jwt.getSubject();
        Instant issuedAt = jwt.getIssuedAt();
        if (sub != null && !sub.isBlank() && issuedAt != null) {
            String uvtKey = "uvt:" + sub;
            String uvtValue = redisService.get(uvtKey);
            if (uvtValue != null && !uvtValue.isBlank()) {
                try {
                    long uvtEpoch = Long.parseLong(uvtValue);
                    if (issuedAt.getEpochSecond() < uvtEpoch) {
                        OAuth2Error error = new OAuth2Error(
                                "INVALID_TOKEN",
                                "Access token issued before user security version timestamp",
                                null
                        );
                        return OAuth2TokenValidatorResult.failure(error);
                    }
                } catch (NumberFormatException ignored) {
                }
            }
        }

        return OAuth2TokenValidatorResult.success();
    }
}
