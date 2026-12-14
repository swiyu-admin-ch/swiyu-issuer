package ch.admin.bj.swiyu.issuer.domain.credentialoffer;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

/**
 * Publication record of a {@link StatusList}.
 *
 * <p>Every committed change of the status list content increments {@code contentVersion}. A successful upload to the
 * status registry stores the uploaded version in {@code publishedVersion}. The list is pending publication while
 * {@code contentVersion > publishedVersion}.</p>
 *
 * <p>{@code lockOwner} and {@code lockedUntil} form a lease-based lock which serializes uploads of the same list
 * across all instances, without holding a database lock while the upload runs.</p>
 *
 * <p>All state changes go through the native statements of {@link StatusListPublicationRepository}, so this entity is
 * read-only from the application's point of view.</p>
 */
@Entity
@Table(name = "status_list_publication")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class StatusListPublication {

    @Id
    @Column(name = "status_list_id")
    private UUID statusListId;

    @Column(name = "content_version", nullable = false)
    private long contentVersion;

    @Column(name = "published_version", nullable = false)
    private long publishedVersion;

    @Column(name = "lock_owner")
    private UUID lockOwner;

    @Column(name = "locked_until")
    private Instant lockedUntil;

    /**
     * @return {@code true} if the latest content of the status list has not been published yet
     */
    public boolean isPublicationPending() {
        return contentVersion > publishedVersion;
    }
}
