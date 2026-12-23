package ch.admin.bj.swiyu.issuer.domain.oauth;

import jakarta.persistence.*;
import lombok.*;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import java.time.Instant;

@Entity
@Getter
@Setter
@Builder
@NoArgsConstructor(access = AccessLevel.PROTECTED) // JPA
@AllArgsConstructor
@EntityListeners(AuditingEntityListener.class)
@Table(name = "dpop_cache")
public class DPoPCacheEntry {
    @Id
    String key;
    @Column(name = "jwk_thumbprint")
    String jwkThumbprint;

    @Column(name = "issued_at")
    Instant issuedAt;

    @Column(name = "expires_at")
    Instant expiresAt;
}
