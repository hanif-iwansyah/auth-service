package com.example.auth.service;

import com.example.auth.config.AuthProperties;
import com.example.auth.domain.SigningKey;
import com.example.auth.infra.CryptoService;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Service
public class JwtTokenService {

    private final SigningKeyService signingKeyService;
    private final CryptoService cryptoService;
    private final AuthProperties authProperties;
    private final JsonMapper jsonMapper;
    private final Clock clock;

    public JwtTokenService(SigningKeyService signingKeyService,
                           CryptoService cryptoService,
                           AuthProperties authProperties,
                           JsonMapper jsonMapper,
                           Clock clock) {
        this.signingKeyService = signingKeyService;
        this.cryptoService = cryptoService;
        this.authProperties = authProperties;
        this.jsonMapper = jsonMapper;
        this.clock = clock;
    }

    public IssuedAccessToken generateAccessToken(UUID userId, UUID sessionId, Set<String> roles, List<String> amr, Instant authTime) {
        SigningKey activeKey = signingKeyService.getActiveSigningKey()
                .orElseThrow(() -> new RuntimeException("No active signing key available"));

        Instant now = Instant.now(clock);
        Instant expiresAt = now.plus(authProperties.accessTokenLifetimeMinutes(), ChronoUnit.MINUTES);
        String jti = UUID.randomUUID().toString();

        Map<String, Object> headerMap = Map.of(
                "alg", "ES256",
                "typ", "JWT",
                "kid", activeKey.getKid()
        );

        Map<String, Object> claimsMap = new java.util.HashMap<>();
        claimsMap.put("iss", authProperties.issuer());
        claimsMap.put("aud", authProperties.audience());
        claimsMap.put("sub", userId.toString());
        claimsMap.put("jti", jti);
        claimsMap.put("iat", now.getEpochSecond());
        claimsMap.put("exp", expiresAt.getEpochSecond());
        claimsMap.put("roles", roles);
        claimsMap.put("sid", sessionId.toString());
        claimsMap.put("amr", amr);
        claimsMap.put("auth_time", authTime != null ? authTime.getEpochSecond() : now.getEpochSecond());

        try {
            String headerJson = jsonMapper.writeValueAsString(headerMap);
            String claimsJson = jsonMapper.writeValueAsString(claimsMap);

            String encodedHeader = base64UrlEncode(headerJson.getBytes(StandardCharsets.UTF_8));
            String encodedClaims = base64UrlEncode(claimsJson.getBytes(StandardCharsets.UTF_8));

            String signingInput = encodedHeader + "." + encodedClaims;

            PrivateKey privateKey = loadPrivateKey(activeKey.getPrivateKeyEnc());
            byte[] signatureBytes = sign(signingInput, privateKey);
            String encodedSignature = base64UrlEncode(signatureBytes);

            String jwtToken = signingInput + "." + encodedSignature;
            long expiresInSeconds = authProperties.accessTokenLifetimeMinutes() * 60L;

            return new IssuedAccessToken(jwtToken, jti, expiresInSeconds);
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate JWT access token", e);
        }
    }

    private PrivateKey loadPrivateKey(String encryptedPrivateKeyBase64) {
        try {
            String decryptedPrivateKeyBase64 = cryptoService.decrypt(encryptedPrivateKeyBase64);
            byte[] pkcs8Bytes = Base64.getDecoder().decode(decryptedPrivateKeyBase64);
            PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(pkcs8Bytes);
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            return keyFactory.generatePrivate(keySpec);
        } catch (Exception e) {
            throw new RuntimeException("Failed to load private signing key", e);
        }
    }

    private byte[] sign(String input, PrivateKey privateKey) {
        try {
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(privateKey);
            signature.update(input.getBytes(StandardCharsets.UTF_8));
            byte[] derSignature = signature.sign();
            return derToP1363(derSignature);
        } catch (Exception e) {
            throw new RuntimeException("Failed to sign JWT input", e);
        }
    }

    private byte[] derToP1363(byte[] derSignature) {
        try {
            int offset = 3;
            int rLength = derSignature[offset];
            int rStartIndex = (derSignature[offset + 1] == 0 && rLength > 32) ? offset + 2 : offset + 1;
            int rActualLength = rLength > 32 ? rLength - 1 : rLength;

            int sMarker = offset + rLength + 1;
            int sLength = derSignature[sMarker];
            int sStartIndex = (derSignature[sMarker + 1] == 0 && sLength > 32) ? sMarker + 2 : sMarker + 1;
            int sActualLength = sLength > 32 ? sLength - 1 : sLength;

            byte[] p1363 = new byte[64];
            System.arraycopy(derSignature, rStartIndex, p1363, 32 - rActualLength, rActualLength);
            System.arraycopy(derSignature, sStartIndex, p1363, 64 - sActualLength, sActualLength);
            return p1363;
        } catch (Exception e) {
            throw new RuntimeException("Failed to convert DER signature to P1363 format", e);
        }
    }

    private String base64UrlEncode(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    public record IssuedAccessToken(
            String accessToken,
            String jti,
            long expiresIn
    ) {}
}
