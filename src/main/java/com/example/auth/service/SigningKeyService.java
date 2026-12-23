package com.example.auth.service;

import com.example.auth.config.AuthProperties;
import com.example.auth.domain.Enums;
import com.example.auth.domain.SigningKey;
import com.example.auth.infra.CryptoService;
import com.example.auth.repository.SigningKeyRepository;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import jakarta.annotation.PostConstruct;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Service
public class SigningKeyService {

    private final SigningKeyRepository signingKeyRepository;
    private final CryptoService cryptoService;
    private final AuthProperties authProperties;
    private final JsonMapper jsonMapper;
    private final Clock clock;

    public SigningKeyService(SigningKeyRepository signingKeyRepository,
                             CryptoService cryptoService,
                             AuthProperties authProperties,
                             JsonMapper jsonMapper,
                             Clock clock) {
        this.signingKeyRepository = signingKeyRepository;
        this.cryptoService = cryptoService;
        this.authProperties = authProperties;
        this.jsonMapper = jsonMapper;
        this.clock = clock;
    }

    @PostConstruct
    @Transactional
    public void init() {
        Optional<SigningKey> activeKeyOpt = signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE);
        if (activeKeyOpt.isEmpty()) {
            generateNewActiveKeyWithoutCheckingRepository();
        }
    }

    @Transactional
    public void generateNewActiveKey() {
        Instant now = Instant.now(clock);
        
        Optional<SigningKey> currentActiveOpt = signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE);
        if (currentActiveOpt.isPresent()) {
            SigningKey currentActive = currentActiveOpt.get();
            currentActive.setStatus(Enums.SigningKeyStatus.RETIRED);
            currentActive.setRetiredAt(now);
            signingKeyRepository.save(currentActive);
        }

        generateNewActiveKeyWithoutCheckingRepository();
    }

    private void generateNewActiveKeyWithoutCheckingRepository() {
        Instant now = Instant.now(clock);

        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
            keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair keyPair = keyPairGenerator.generateKeyPair();

            String kid = UUID.randomUUID().toString();
            String algorithm = "ES256";

            ECPublicKey pubKey = (ECPublicKey) keyPair.getPublic();
            byte[] xBytes = pubKey.getW().getAffineX().toByteArray();
            byte[] yBytes = pubKey.getW().getAffineY().toByteArray();

            byte[] x32 = fixCoordinateLength(xBytes, 32);
            byte[] y32 = fixCoordinateLength(yBytes, 32);

            String xBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(x32);
            String yBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(y32);

            Map<String, Object> jwkMap = Map.of(
                    "kty", "EC",
                    "crv", "P-256",
                    "x", xBase64,
                    "y", yBase64,
                    "use", "sig",
                    "alg", algorithm,
                    "kid", kid
            );

            String publicJwk = jsonMapper.writeValueAsString(jwkMap);

            byte[] privateKeyBytes = keyPair.getPrivate().getEncoded();
            String privateKeyBase64 = Base64.getEncoder().encodeToString(privateKeyBytes);
            String privateKeyEnc = cryptoService.encrypt(privateKeyBase64);

            SigningKey newKey = new SigningKey(
                    kid,
                    algorithm,
                    publicJwk,
                    privateKeyEnc,
                    Enums.SigningKeyStatus.ACTIVE,
                    now
            );

            signingKeyRepository.save(newKey);
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate EC P-256 signing key pair", e);
        }
    }

    @Scheduled(cron = "0 0 0 * * *")
    @Transactional
    public void rotateKeysIfNeeded() {
        Instant now = Instant.now(clock);
        Optional<SigningKey> activeKeyOpt = signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE);
        
        if (activeKeyOpt.isPresent()) {
            SigningKey activeKey = activeKeyOpt.get();
            Instant rotationThreshold = activeKey.getCreatedAt().plus(30, ChronoUnit.DAYS);
            if (!now.isBefore(rotationThreshold)) {
                generateNewActiveKey();
            }
        } else {
            generateNewActiveKey();
        }

        Instant deletionThreshold = now.minus(7, ChronoUnit.DAYS);
        signingKeyRepository.deleteAllByRetiredAtBefore(deletionThreshold);
    }

    public Map<String, Object> getJwks() {
        Instant now = Instant.now(clock);
        Instant retiredThreshold = now.minus(7, ChronoUnit.DAYS);

        List<SigningKey> validKeys = signingKeyRepository.findByStatusOrRetiredAtAfter(
                Enums.SigningKeyStatus.ACTIVE,
                retiredThreshold
        );

        List<Map<String, Object>> keysList = validKeys.stream().map(key -> {
            try {
                @SuppressWarnings("unchecked")
                Map<String, Object> jwkMap = jsonMapper.readValue(key.getPublicJwk(), Map.class);
                return jwkMap;
            } catch (Exception e) {
                throw new RuntimeException("Failed to parse public JWK", e);
            }
        }).toList();

        return Map.of("keys", keysList);
    }

    public Optional<SigningKey> getActiveSigningKey() {
        return signingKeyRepository.findByStatus(Enums.SigningKeyStatus.ACTIVE);
    }

    private byte[] fixCoordinateLength(byte[] src, int targetLength) {
        if (src.length == targetLength) {
            return src;
        }
        if (src.length > targetLength) {
            byte[] dest = new byte[targetLength];
            System.arraycopy(src, src.length - targetLength, dest, 0, targetLength);
            return dest;
        }
        byte[] dest = new byte[targetLength];
        System.arraycopy(src, 0, dest, targetLength - src.length, src.length);
        return dest;
    }
}
