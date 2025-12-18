package cloud.devyard.prem.refreshToken;

import cloud.devyard.user.UserEntity;
import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "refresh_token", indexes = {
    @Index(name = "idx_token_id", columnList = "token_id", unique = true),
    @Index(name = "idx_user_id", columnList = "user_id")
})
public class RefreshTokenEntity {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "token_id", nullable = false, length = 64, unique = true)
    private String tokenId;

    @Column(name = "secret_hash", nullable = false, length = 255)
    private String secretHash;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    private UserEntity user;

    @Column(name = "issued_at", nullable = false)
    private LocalDateTime issuedAt = LocalDateTime.now();

    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;

    @Column(nullable = false)
    private boolean revoked = false;

    public RefreshTokenEntity() {}

    public Long getId(){ return id; }
    public String getTokenId(){ return tokenId; }
    public void setTokenId(String tokenId){ this.tokenId = tokenId; }
    public String getSecretHash(){ return secretHash; }
    public void setSecretHash(String secretHash){ this.secretHash = secretHash; }
    public UserEntity getUser(){ return user; }
    public void setUser(UserEntity u){ this.user = u; }
    public LocalDateTime getIssuedAt(){ return issuedAt; }
    public void setIssuedAt(LocalDateTime t){ this.issuedAt = t; }
    public LocalDateTime getExpiresAt(){ return expiresAt; }
    public void setExpiresAt(LocalDateTime t){ this.expiresAt = t; }
    public boolean isRevoked(){ return revoked; }
    public void setRevoked(boolean r){ this.revoked = r; }
}
