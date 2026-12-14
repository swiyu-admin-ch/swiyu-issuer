package ch.admin.bj.swiyu.issuer.service.statusregistry;

import ch.admin.bj.swiyu.issuer.common.exception.UpdateStatusListException;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class StatusRegistryUploadLimiterTest {

    private ExecutorService executor;

    @BeforeEach
    void setUp() {
        executor = Executors.newFixedThreadPool(8);
    }

    @AfterEach
    void tearDown() {
        executor.shutdownNow();
    }

    @Test
    void runWithSlot_concurrentUploads_neverRunMoreThanMaxConcurrentUploads() throws Exception {
        var limiter = new StatusRegistryUploadLimiter(2, Duration.ofSeconds(10));
        var running = new AtomicInteger();
        var maxRunning = new AtomicInteger();
        var start = new CountDownLatch(1);
        var uploads = new ArrayList<Future<?>>();

        for (int i = 0; i < 8; i++) {
            uploads.add(executor.submit(() -> {
                start.await();
                limiter.runWithSlot(() -> {
                    maxRunning.accumulateAndGet(running.incrementAndGet(), Math::max);
                    sleep(50);
                    running.decrementAndGet();
                });
                return null;
            }));
        }
        start.countDown();
        for (var upload : uploads) {
            upload.get(10, TimeUnit.SECONDS);
        }

        assertThat(maxRunning.get()).isEqualTo(2);
    }

    @Test
    void runWithSlot_noSlotFreeWithinWaitTimeout_throwsUpdateStatusListExceptionWithoutRunningUpload() throws Exception {
        var limiter = new StatusRegistryUploadLimiter(1, Duration.ofMillis(100));
        var slotTaken = new CountDownLatch(1);
        var releaseSlot = new CountDownLatch(1);
        var runningUpload = executor.submit(() -> limiter.runWithSlot(() -> {
            slotTaken.countDown();
            await(releaseSlot);
        }));
        assertThat(slotTaken.await(5, TimeUnit.SECONDS)).isTrue();
        var uploaded = new AtomicInteger();

        assertThatThrownBy(() -> limiter.runWithSlot(uploaded::incrementAndGet))
                .isInstanceOf(UpdateStatusListException.class)
                .hasMessageContaining("upload slot");
        assertThat(uploaded.get()).isZero();

        releaseSlot.countDown();
        runningUpload.get(5, TimeUnit.SECONDS);
    }

    @Test
    void runWithSlot_uploadFails_releasesSlot() {
        var limiter = new StatusRegistryUploadLimiter(1, Duration.ofMillis(100));
        var uploaded = new AtomicInteger();

        assertThatThrownBy(() -> limiter.runWithSlot(() -> {
            throw new UpdateStatusListException("registry down");
        })).isInstanceOf(UpdateStatusListException.class).hasMessage("registry down");
        limiter.runWithSlot(uploaded::incrementAndGet);

        assertThat(uploaded.get()).isEqualTo(1);
    }

    @Test
    void constructor_lessThanOneUpload_throwsIllegalArgumentException() {
        var timeout = Duration.ofSeconds(1);
        assertThatThrownBy(() -> new StatusRegistryUploadLimiter(0, timeout))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void halfOfConnectionPool_hikariPool_returnsHalfOfMaximumPoolSize() {
        try (var dataSource = new HikariDataSource()) {
            dataSource.setMaximumPoolSize(5);

            assertThat(StatusRegistryUploadLimiter.halfOfConnectionPool(dataSource)).isEqualTo(2);
        }
    }

    @Test
    void halfOfConnectionPool_hikariPoolOfOne_returnsOne() {
        try (var dataSource = new HikariDataSource()) {
            dataSource.setMaximumPoolSize(1);

            assertThat(StatusRegistryUploadLimiter.halfOfConnectionPool(dataSource)).isEqualTo(1);
        }
    }

    @Test
    void halfOfConnectionPool_otherDataSource_assumesDefaultPoolSize() throws SQLException {
        var dataSource = mock(DataSource.class);
        when(dataSource.isWrapperFor(HikariDataSource.class)).thenReturn(false);

        assertThat(StatusRegistryUploadLimiter.halfOfConnectionPool(dataSource))
                .isEqualTo(StatusRegistryUploadLimiter.DEFAULT_CONNECTION_POOL_SIZE / 2);
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
