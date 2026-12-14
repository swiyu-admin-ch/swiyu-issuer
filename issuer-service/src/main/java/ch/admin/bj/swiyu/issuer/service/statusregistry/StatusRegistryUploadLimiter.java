package ch.admin.bj.swiyu.issuer.service.statusregistry;

import ch.admin.bj.swiyu.issuer.common.exception.UpdateStatusListException;
import com.zaxxer.hikari.HikariDataSource;
import lombok.extern.slf4j.Slf4j;

import javax.sql.DataSource;
import java.sql.SQLException;
import java.time.Duration;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * Limits the number of status list uploads to the Status Registry that run at the same time on this instance.
 * <p>
 * A status list upload runs inside the database transaction of the status change, so every upload holds a pooled
 * database connection while it waits for the registry, and a token refresh after a {@code 401} needs further
 * connections. This limiter allows at most half of the connection pool for uploads in flight and fails uploads that
 * get no slot within {@code swiyu.status-registry.upload-slot-wait-timeout}.
 * </p>
 * <p>
 * Uploads waiting for a slot still hold the connection of their transaction, so the limiter cannot keep the pool from
 * running full. It bounds how long waiting uploads block the pool, which lets a token refresh continue after at most
 * the slot wait timeout instead of failing on the connection timeout of the pool.
 * </p>
 */
@Slf4j
public class StatusRegistryUploadLimiter {

    /**
     * Pool size assumed if the data source is not a Hikari pool, matching the Hikari default.
     */
    static final int DEFAULT_CONNECTION_POOL_SIZE = 10;

    private final Semaphore uploadSlots;
    private final int maxConcurrentUploads;
    private final Duration slotWaitTimeout;

    /**
     * @param maxConcurrentUploads maximum number of uploads that run at the same time, at least 1
     * @param slotWaitTimeout      how long an upload waits for a free slot before it fails
     */
    public StatusRegistryUploadLimiter(int maxConcurrentUploads, Duration slotWaitTimeout) {
        if (maxConcurrentUploads < 1) {
            throw new IllegalArgumentException(
                    "maxConcurrentUploads must be at least 1 but was " + maxConcurrentUploads);
        }
        this.uploadSlots = new Semaphore(maxConcurrentUploads, true);
        this.maxConcurrentUploads = maxConcurrentUploads;
        this.slotWaitTimeout = slotWaitTimeout;
    }

    /**
     * Returns half of the maximum pool size of the given data source, but at least 1.
     *
     * @param dataSource the data source of the application, usually a Hikari pool
     * @return the number of uploads that may run at the same time
     */
    public static int halfOfConnectionPool(DataSource dataSource) {
        var poolSize = DEFAULT_CONNECTION_POOL_SIZE;
        try {
            if (dataSource.isWrapperFor(HikariDataSource.class)) {
                poolSize = dataSource.unwrap(HikariDataSource.class).getMaximumPoolSize();
            } else {
                log.warn("Data source is not a Hikari pool, assuming a pool size of {} "
                        + "to limit Status Registry uploads.", poolSize);
            }
        } catch (SQLException e) {
            log.warn("Could not determine the connection pool size, assuming a pool size of {} "
                    + "to limit Status Registry uploads.", poolSize, e);
        }
        return Math.max(1, poolSize / 2);
    }

    /**
     * Runs the given upload as soon as an upload slot is free.
     *
     * @param upload the upload to the Status Registry
     * @throws UpdateStatusListException if no slot becomes free within the slot wait timeout
     */
    public void runWithSlot(Runnable upload) {
        acquireSlot();
        try {
            upload.run();
        } finally {
            uploadSlots.release();
        }
    }

    private void acquireSlot() {
        try {
            if (!uploadSlots.tryAcquire(slotWaitTimeout.toNanos(), TimeUnit.NANOSECONDS)) {
                log.warn("No free Status Registry upload slot within {}, {} uploads are already running.",
                        slotWaitTimeout, maxConcurrentUploads);
                throw new UpdateStatusListException(
                        "Failed to update status list - no free Status Registry upload slot within %s."
                                .formatted(slotWaitTimeout));
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UpdateStatusListException(
                    "Failed to update status list - interrupted while waiting for a Status Registry upload slot.", e);
        }
    }
}
