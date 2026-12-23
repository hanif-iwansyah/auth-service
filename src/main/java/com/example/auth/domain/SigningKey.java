package com.example.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;

@Entity
@Table(name = "signing_keys")
public class SigningKey {

    @Id
    @Size(max = 36)
    @Column(name = "kid", nullable = false, length = 36, updatable = false)
    private String kid;

    @NotNull
    @Size(max = 10)
    @Column(name = "algorithm", nullable = false, length = 10)
    private String algorithm;

    @NotNull
    @Column(name = "public_jwk", nullable = false, columnDefinition = "TEXT")
    private String publicJwk;

    @NotNull
    @Column(name = "private_key_enc", nullable = false, columnDefinition = "TEXT")
    private String privateKeyEnc;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 10)
    private Enums.SigningKeyStatus status;

    @NotNull
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "retired_at")
    private Instant retiredAt;

    protected SigningKey() {
    }

    public SigningKey(String kid, String algorithm, String publicJwk, String privateKeyEnc,
                      Enums.SigningKeyStatus status, Instant createdAt) {
        this.kid = kid;
        this.algorithm = algorithm;
        this.publicJwk = publicJwk;
        this.privateKeyEnc = privateKeyEnc;
        this.status = status;
        this.createdAt = createdAt;
    }

    public String getKid() {
        return kid;
    }

    public void setKid(String kid) {
        this.kid = kid;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public void setAlgorithm(String algorithm) {
        this.algorithm = algorithm;
    }

    public String getPublicJwk() {
        return publicJwk;
    }

    public void setPublicJwk(String publicJwk) {
        this.publicJwk = publicJwk;
    }

    public String getPrivateKeyEnc() {
        return privateKeyEnc;
    }

    public void setPrivateKeyEnc(String privateKeyEnc) {
        this.privateKeyEnc = privateKeyEnc;
    }

    public Enums.SigningKeyStatus getStatus() {
        return status;
    }

    public void setStatus(Enums.SigningKeyStatus status) {
        this.status = status;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getRetiredAt() {
        return retiredAt;
    }

    public void setRetiredAt(Instant retiredAt) {
        this.retiredAt = retiredAt;
    }
}
