package com.mapinboot.starter.snapshot;

import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.common.SafeStackTraceFormatter;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.snapshot.Snapshot;
import java.io.IOException;
import java.nio.channels.ClosedByInterruptException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.FileLockInterruptionException;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BiConsumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

// Snapshot JSON의 원자적 저장·복원·구조 이력 및 보존기간 관리
public class LocalSnapshotStore {
    private static final Log log = LogFactory.getLog(LocalSnapshotStore.class);
    private static final String TRANSACTION_LOCK_FILE = ".mapinboot-snapshot-store.lock";
    private static final Pattern MANAGED_FILE = Pattern.compile("snapshot-[0-9a-fA-F-]{36}\\.json");
    private static final ConcurrentMap<Path, DirectoryLock> DIRECTORY_LOCKS = new ConcurrentHashMap<>();

    private final Path directory;
    private final int retentionDays;
    private final SnapshotJsonCodec codec;
    private final boolean detailedDebugEnabled;
    private final ThreadLocal<BiConsumer<ErrorCode, Integer>> diagnosticSink = new ThreadLocal<>();

    public LocalSnapshotStore(Path directory, int retentionDays, SnapshotJsonCodec codec) {
        this(directory, retentionDays, codec, false);
    }

    public LocalSnapshotStore(
            Path directory, int retentionDays, SnapshotJsonCodec codec, boolean detailedDebugEnabled) {
        if (directory == null || codec == null || retentionDays < 1 || retentionDays > 90) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Snapshot 저장 설정이 올바르지 않습니다.");
        }
        this.directory = directory.normalize();
        this.retentionDays = retentionDays;
        this.codec = codec;
        this.detailedDebugEnabled = detailedDebugEnabled;
    }

    public Optional<Snapshot> loadLatest(String serviceId) {
        if (isBlank(serviceId)) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Snapshot 복원 serviceId가 비어 있습니다.");
        }
        if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        return withDirectoryLock(() -> readSnapshots(serviceId, true, diagnosticSink.get(), true).stream()
                .max(Comparator.comparing(stored -> stored.snapshot().capturedAt()))
                .map(StoredSnapshot::snapshot), false);
    }

    /**
     * Snapshot 읽기 진단을 호출자 집계기에 전달하는 조회 경계
     * @param serviceId 대상 서비스 식별자
     * @param diagnostics 오류 코드와 발생 수를 전달할 집계 함수
     * @return 가장 최근 Snapshot, 없으면 빈 Optional
     * @throws MapInBootException serviceId 미설정
     */
    public Optional<Snapshot> loadLatestWithDiagnostics(
            String serviceId, BiConsumer<ErrorCode, Integer> diagnostics) {
        return withDiagnosticSink(diagnostics, () -> loadLatest(serviceId));
    }

    public Optional<Snapshot> save(Snapshot snapshot, boolean complete) {
        if (snapshot == null) {
            throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "저장할 Snapshot이 없습니다.");
        }
        if (!isSupportedSchema(snapshot.schemaVersion())) {
            throw new MapInBootException(ErrorCode.UNSUPPORTED_SCHEMA, "지원하지 않는 Snapshot schemaVersion입니다.");
        }
        String json = codec.encode(snapshot);
        boolean analysisComplete = isAnalysisComplete(snapshot);
        if (complete && !analysisComplete) {
            throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT,
                    "Snapshot 완전성 인자와 저장 데이터가 일치하지 않습니다.");
        }
        if (!analysisComplete && snapshot.nodes().isEmpty()) {
            return Optional.empty();
        }
        prepareDirectoryForWrite();
        return withDirectoryLock(() -> saveTransaction(snapshot, json, analysisComplete), true);
    }

    private Optional<Snapshot> saveTransaction(
            Snapshot snapshot, String json, boolean analysisComplete) {
        List<StoredSnapshot> existing = readSnapshots(snapshot.serviceId(), false, diagnosticSink.get(), true);
        Optional<StoredSnapshot> latestAny = latest(existing);
        Optional<StoredSnapshot> latestComplete = existing.stream()
                .filter(stored -> isComplete(stored.snapshot()))
                .max(Comparator.comparing(stored -> stored.snapshot().capturedAt()));
        Optional<StoredSnapshot> latestReusable = existing.stream()
                .filter(stored -> isReusable(snapshot, stored.snapshot()))
                .max(Comparator.comparing(stored -> stored.snapshot().capturedAt()));
        Optional<StoredSnapshot> latestReusableComplete = existing.stream()
                .filter(stored -> isComplete(stored.snapshot()))
                .filter(stored -> isReusable(snapshot, stored.snapshot()))
                .max(Comparator.comparing(stored -> stored.snapshot().capturedAt()));

        if (!analysisComplete) {
            // 동일 입력의 저장본을 우선 재사용하고 없을 때만 불완전 Snapshot 보관
            if (latestReusableComplete.isPresent()) {
                return Optional.of(latestReusableComplete.get().snapshot());
            }
            if (latestReusable.isPresent()) {
                return Optional.of(latestReusable.get().snapshot());
            }
            Path target = newTarget();
            writeAtomically(target, json);
            return cleanupAfterSaveSafely(snapshot.serviceId(), diagnosticSink.get(), existing, target);
        }

        if (isComplete(snapshot) && latestComplete.isPresent()
                && storageKey(latestComplete.get().snapshot()).equals(storageKey(snapshot))) {
            Snapshot previous = latestComplete.get().snapshot();
            if (!snapshot.capturedAt().isAfter(previous.capturedAt())) {
                return Optional.of(previous);
            }
            Snapshot updated = withSnapshotId(snapshot, previous.snapshotId());
            Path target = newTarget();
            writeAtomically(target, codec.encode(updated));
            return cleanupAfterSaveSafely(snapshot.serviceId(), diagnosticSink.get(), existing, target);
        }

        if (!isComplete(snapshot) && latestAny.isPresent()
                && !isComplete(latestAny.get().snapshot())
                && storageKey(latestAny.get().snapshot()).equals(storageKey(snapshot))) {
            Snapshot previous = latestAny.get().snapshot();
            if (!snapshot.capturedAt().isAfter(previous.capturedAt())) {
                return Optional.of(previous);
            }
            Snapshot updated = withSnapshotId(snapshot, previous.snapshotId());
            Path target = newTarget();
            writeAtomically(target, codec.encode(updated));
            return cleanupAfterSaveSafely(snapshot.serviceId(), diagnosticSink.get(), existing, target);
        }

        Path target = newTarget();
        writeAtomically(target, json);
        return cleanupAfterSaveSafely(snapshot.serviceId(), diagnosticSink.get(), existing, target);
    }

    private <T> T withDirectoryLock(Supplier<T> operation, boolean writing) {
        DirectoryLock lock = DIRECTORY_LOCKS.compute(directory, (path, current) -> {
            DirectoryLock selected = current == null ? new DirectoryLock() : current;
            selected.references++;
            return selected;
        });
        lock.lock.lock();
        boolean interrupted = false;
        try {
            while (true) {
                try {
                    if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
                        if (writing) {
                            throw snapshotWriteFailed(null);
                        }
                        return operation.get();
                    }
                    if (Files.isSymbolicLink(directory) || !Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
                        throw writing ? snapshotWriteFailed(null) : snapshotReadFailed(null);
                    }
                    Path lockFile = directory.resolve(TRANSACTION_LOCK_FILE);
                    if (Files.isSymbolicLink(lockFile)) {
                        throw writing ? snapshotWriteFailed(null) : snapshotReadFailed(null);
                    }
                    try (FileChannel channel = FileChannel.open(
                            lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                        if (Files.isSymbolicLink(lockFile)
                                || !Files.isRegularFile(lockFile, LinkOption.NOFOLLOW_LINKS)) {
                            throw writing ? snapshotWriteFailed(null) : snapshotReadFailed(null);
                        }
                        try (FileLock fileLock = acquireFileLock(channel)) {
                            return operation.get();
                        }
                    }
                } catch (FileLockInterruptionException | ClosedByInterruptException exception) {
                    interrupted = true;
                    Thread.interrupted();
                } catch (IOException exception) {
                    logSafeTrace("Snapshot 저장소 잠금", exception);
                    throw writing ? snapshotWriteFailed(exception) : snapshotReadFailed(exception);
                }
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
            lock.lock.unlock();
            DIRECTORY_LOCKS.compute(directory, (path, current) -> {
                if (current != lock) {
                    return current;
                }
                lock.references--;
                return lock.references == 0 ? null : lock;
            });
        }
    }

    private FileLock acquireFileLock(FileChannel channel) throws IOException {
        boolean interrupted = Thread.interrupted();
        try {
            while (true) {
                try {
                    FileLock acquired = channel.tryLock();
                    if (acquired != null) {
                        return acquired;
                    }
                } catch (OverlappingFileLockException ignored) {
                    // 다른 Snapshot 저장소 인스턴스의 잠금 해제 주기 대기
                }
                if (Thread.interrupted()) {
                    interrupted = true;
                }
                LockSupport.parkNanos(10_000_000L);
            }
        } finally {
            if (interrupted || Thread.interrupted()) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static final class DirectoryLock {
        private final ReentrantLock lock = new ReentrantLock();
        private int references;
    }

    /**
     * Snapshot 저장 부수 진단을 호출자 집계기에 전달하는 저장 경계
     * @param snapshot 저장 대상 Snapshot
     * @param complete 분석 완전성 상태
     * @param diagnostics 오류 코드와 발생 수를 전달할 집계 함수
     * @return 저장 또는 재사용된 Snapshot, 저장 생략 시 빈 Optional
     * @throws MapInBootException 입력 검증 또는 Snapshot 저장 실패
     */
    public Optional<Snapshot> saveWithDiagnostics(
            Snapshot snapshot, boolean complete, BiConsumer<ErrorCode, Integer> diagnostics) {
        return withDiagnosticSink(diagnostics, () -> save(snapshot, complete));
    }

    private List<StoredSnapshot> readSnapshots(
            String serviceId, boolean failIfNoValid, BiConsumer<ErrorCode, Integer> diagnostics,
            boolean logIssues) {
        if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            return List.of();
        }
        if (Files.isSymbolicLink(directory) || !Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
            throw snapshotReadFailed(null);
        }

        List<StoredSnapshot> snapshots = new ArrayList<>();
        Map<ErrorCode, Integer> issueCounts = new java.util.LinkedHashMap<>();
        boolean foundManagedFile = false;
        MapInBootException firstFailure = null;
        try (DirectoryStream<Path> paths = Files.newDirectoryStream(directory)) {
            for (Path path : paths) {
                if (!MANAGED_FILE.matcher(path.getFileName().toString()).matches()) {
                    continue;
                }
                foundManagedFile = true;
                if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                    MapInBootException readFailure = snapshotReadFailed(null);
                    firstFailure = firstFailure == null ? readFailure : firstFailure;
                    countReadIssue(issueCounts, readFailure);
                    continue;
                }
                try {
                    Snapshot snapshot = codec.decode(Files.readString(path, StandardCharsets.UTF_8));
                    if (serviceId != null && !serviceId.equals(snapshot.serviceId())) {
                        continue;
                    }
                    if (!isSupportedSchema(snapshot.schemaVersion())) {
                        throw new MapInBootException(ErrorCode.UNSUPPORTED_SCHEMA,
                                "지원하지 않는 Snapshot schemaVersion입니다.");
                    }
                    snapshots.add(new StoredSnapshot(path, snapshot));
                } catch (MapInBootException exception) {
                    logSafeTrace("Snapshot 읽기", exception);
                    firstFailure = firstFailure == null ? exception : firstFailure;
                    countReadIssue(issueCounts, exception);
                } catch (IOException exception) {
                    logSafeTrace("Snapshot 읽기", exception);
                    MapInBootException readFailure = snapshotReadFailed(exception);
                    firstFailure = firstFailure == null ? readFailure : firstFailure;
                    countReadIssue(issueCounts, readFailure);
                }
            }
        } catch (IOException exception) {
            logSafeTrace("Snapshot 디렉터리 조회", exception);
            throw snapshotReadFailed(exception);
        }
        // 관리 대상 파일이 있으나 유효본이 전혀 없을 때 복원 실패를 명시
        if (snapshots.isEmpty() && foundManagedFile && failIfNoValid && firstFailure != null) {
            throw firstFailure;
        }
        if (diagnostics != null) {
            issueCounts.forEach(diagnostics);
        } else if (logIssues) {
            logReadIssues(issueCounts);
        }
        return snapshots;
    }

    private void prepareDirectoryForWrite() {
        try {
            if (Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
                if (Files.isSymbolicLink(directory) || !Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
                    throw snapshotWriteFailed(null);
                }
                return;
            }
            Files.createDirectories(directory);
            if (Files.isSymbolicLink(directory) || !Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
                throw snapshotWriteFailed(null);
            }
        } catch (MapInBootException exception) {
            throw exception;
        } catch (IOException exception) {
            logSafeTrace("Snapshot 디렉터리 준비", exception);
            throw snapshotWriteFailed(exception);
        }
    }

    private Path newTarget() {
        return directory.resolve("snapshot-" + UUID.randomUUID() + ".json");
    }

    private void writeAtomically(Path target, String json) {
        if (!isManagedTarget(target)) {
            throw snapshotWriteFailed(null);
        }
        Path temporary = null;
        try {
            temporary = Files.createTempFile(directory, ".snapshot-", ".tmp");
            Files.writeString(temporary, json, StandardCharsets.UTF_8,
                    StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS) && Files.isSymbolicLink(target)) {
                throw snapshotWriteFailed(null);
            }
            // 완성된 임시 파일만 대상 경로에 원자적으로 교체
            Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            temporary = null;
        } catch (AtomicMoveNotSupportedException exception) {
            logSafeTrace("Snapshot 원자 저장", exception);
            throw snapshotWriteFailed(exception);
        } catch (MapInBootException exception) {
            throw exception;
        } catch (IOException exception) {
            logSafeTrace("Snapshot 원자 저장", exception);
            throw snapshotWriteFailed(exception);
        } finally {
            if (temporary != null) {
                try {
                    Files.deleteIfExists(temporary);
                } catch (IOException ignored) {
                    // 임시 파일 정리 실패는 원래 저장 오류에 종속
                }
            }
        }
    }

    private Optional<Snapshot> cleanupAfterSave(
            String serviceId, List<StoredSnapshot> existing, Path savedPath) {
        List<StoredSnapshot> snapshots = new ArrayList<>(existing);
        readSavedSnapshot(serviceId, savedPath).ifPresent(snapshots::add);
        if (snapshots.isEmpty()) {
            return Optional.empty();
        }

        Instant cutoff = Instant.now().minus(retentionDays, ChronoUnit.DAYS);
        Optional<StoredSnapshot> latestAny = latest(snapshots);
        Optional<StoredSnapshot> latestComplete = snapshots.stream()
                .filter(stored -> isComplete(stored.snapshot()))
                .max(Comparator.comparing(stored -> stored.snapshot().capturedAt()));
        Map<String, StoredSnapshot> newestByFingerprint = new HashMap<>();
        for (StoredSnapshot stored : snapshots) {
            if (!isComplete(stored.snapshot())) {
                continue;
            }
            newestByFingerprint.merge(storageKey(stored.snapshot()), stored,
                    (left, right) -> left.snapshot().capturedAt().isAfter(right.snapshot().capturedAt()) ? left : right);
        }

        Set<Path> keep = new HashSet<>();
        latestAny.ifPresent(stored -> keep.add(stored.path()));
        latestComplete.ifPresent(stored -> keep.add(stored.path()));
        newestByFingerprint.values().stream()
                .filter(stored -> !stored.snapshot().capturedAt().isBefore(cutoff))
                .forEach(stored -> keep.add(stored.path()));

        for (StoredSnapshot stored : snapshots) {
            boolean duplicateComplete = isComplete(stored.snapshot())
                    && !newestByFingerprint.get(storageKey(stored.snapshot())).path().equals(stored.path());
            boolean expired = stored.snapshot().capturedAt().isBefore(cutoff);
            if ((duplicateComplete || expired) && !keep.contains(stored.path())) {
                deleteManaged(stored.path());
            }
        }
        return latestAny.map(StoredSnapshot::snapshot);
    }

    private Optional<StoredSnapshot> readSavedSnapshot(String serviceId, Path path) {
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        try {
            Snapshot snapshot = codec.decode(Files.readString(path, StandardCharsets.UTF_8));
            if (!serviceId.equals(snapshot.serviceId())
                    || !isSupportedSchema(snapshot.schemaVersion())) {
                return Optional.empty();
            }
            return Optional.of(new StoredSnapshot(path, snapshot));
        } catch (MapInBootException exception) {
            logSafeTrace("Snapshot 저장 검증", exception);
            return Optional.empty();
        } catch (IOException exception) {
            logSafeTrace("Snapshot 저장 검증", exception);
            return Optional.empty();
        }
    }

    private Optional<Snapshot> cleanupAfterSaveSafely(
            String serviceId,
            BiConsumer<ErrorCode, Integer> diagnostics,
            List<StoredSnapshot> existing,
            Path savedPath) {
        try {
            return cleanupAfterSave(serviceId, existing, savedPath);
        } catch (RuntimeException exception) {
            logSafeTrace("Snapshot 보존기간 정리", exception);
            ErrorCode code = exception instanceof MapInBootException mapInBootException
                    ? mapInBootException.getErrorCode() : ErrorCode.SNAPSHOT_WRITE_FAILED;
            if (diagnostics == null) {
                log.warn("[Map in Boot] Snapshot 보존기간 정리 실패 | 오류 " + errorSummary(exception)
                        + " | 조치: 저장 디렉터리 상태를 확인하세요.");
            } else {
                diagnostics.accept(code == null ? ErrorCode.SNAPSHOT_WRITE_FAILED : code, 1);
            }
            return Optional.empty();
        }
    }

    private void deleteManaged(Path path) {
        if (!isManagedTarget(path) || Files.isSymbolicLink(path)) {
            throw snapshotWriteFailed(null);
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException exception) {
            logSafeTrace("Snapshot 정리", exception);
            throw snapshotWriteFailed(exception);
        }
    }

    private void logSafeTrace(String phase, Throwable cause) {
        if (!detailedDebugEnabled || !log.isDebugEnabled()) {
            return;
        }
        log.debug(SafeStackTraceFormatter.format(phase, cause));
    }

    private boolean isManagedTarget(Path path) {
        Path normalized = path.normalize();
        return directory.equals(normalized.getParent())
                && MANAGED_FILE.matcher(normalized.getFileName().toString()).matches();
    }

    private Optional<StoredSnapshot> latest(List<StoredSnapshot> snapshots) {
        return snapshots.stream().max(Comparator.comparing(stored -> stored.snapshot().capturedAt()));
    }

    private boolean isAnalysisComplete(Snapshot snapshot) {
        if (snapshot == null || snapshot.analysisStatus().isEmpty()
                || !snapshot.analysisStatus().values().stream().allMatch(AnalysisStatus.READY::equals)
                || snapshot.nodes().isEmpty()) {
            return false;
        }
        return true;
    }

    private boolean isComplete(Snapshot snapshot) {
        return isAnalysisComplete(snapshot) && !snapshot.runtimeArchitecture().coverage().isEmpty()
                && snapshot.runtimeArchitecture().environment().webApplicationType()
                    != com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.WebApplicationType.UNKNOWN
                && snapshot.runtimeArchitecture().coverage().stream()
                .noneMatch(item -> item.state() == com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.CoverageState.PARTIAL
                        || item.state() == com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.CoverageState.UNKNOWN);
    }

    private String storageKey(Snapshot snapshot) {
        return snapshot.sdkVersion() + "|" + snapshot.graphFingerprint() + "|"
                + snapshot.runtimeArchitecture().architectureFingerprint();
    }

    private boolean isReusable(Snapshot current, Snapshot stored) {
        return Objects.equals(current.sdkVersion(), stored.sdkVersion())
                && Objects.equals(current.runtimeArchitecture().architectureFingerprint(),
                stored.runtimeArchitecture().architectureFingerprint());
    }

    private void countReadIssue(Map<ErrorCode, Integer> counts, MapInBootException exception) {
        ErrorCode code = exception.getErrorCode() == null ? ErrorCode.SNAPSHOT_READ_FAILED : exception.getErrorCode();
        counts.merge(code, 1, Integer::sum);
    }

    private void logReadIssues(Map<ErrorCode, Integer> counts) {
        int emitted = 0;
        int overflow = 0;
        int overflowItems = 0;
        for (Map.Entry<ErrorCode, Integer> entry : counts.entrySet()) {
            if (emitted == 5) {
                overflow++;
                overflowItems += entry.getValue();
                continue;
            }
            log.warn("[Map in Boot] Snapshot 자료 건너뜀 | 오류 " + entry.getKey().getCode()
                    + " | " + entry.getValue() + "건 | 영향: 일부 저장본 제외 | 조치: 저장 상태를 확인하세요.");
            emitted++;
        }
        if (overflow > 0) {
            log.warn("[Map in Boot] Snapshot 읽기 추가 오류 " + overflow + "개 그룹, "
                    + overflowItems + "건을 요약했습니다.");
        }
    }

    private String errorSummary(RuntimeException exception) {
        if (exception instanceof MapInBootException mapInBootException) {
            return mapInBootException.getErrorCode().getCode();
        }
        return "예상하지 못한 오류";
    }

    private <T> T withDiagnosticSink(
            BiConsumer<ErrorCode, Integer> diagnostics, Supplier<T> operation) {
        BiConsumer<ErrorCode, Integer> previous = diagnosticSink.get();
        if (diagnostics == null) {
            diagnosticSink.remove();
        } else {
            diagnosticSink.set(diagnostics);
        }
        try {
            return operation.get();
        } finally {
            if (previous == null) {
                diagnosticSink.remove();
            } else {
                diagnosticSink.set(previous);
            }
        }
    }

    private Snapshot withSnapshotId(Snapshot snapshot, String snapshotId) {
        return new Snapshot(snapshotId, snapshot.capturedAt(), snapshot.schemaVersion(), snapshot.sdkVersion(),
                snapshot.serviceId(), snapshot.instanceId(), snapshot.applicationVersion(), snapshot.graphFingerprint(),
                snapshot.nodes(), snapshot.edges(), snapshot.evidence(), snapshot.findings(), snapshot.analysisStatus(),
                snapshot.evidenceDisplayCodes(), snapshot.runtimeArchitecture());
    }

    private MapInBootException snapshotReadFailed(Throwable cause) {
        return cause == null
                ? new MapInBootException(ErrorCode.SNAPSHOT_READ_FAILED, "Snapshot 파일을 읽을 수 없습니다.")
                : new MapInBootException(ErrorCode.SNAPSHOT_READ_FAILED, "Snapshot 파일을 읽을 수 없습니다.", cause);
    }

    private MapInBootException snapshotWriteFailed(Throwable cause) {
        return cause == null
                ? new MapInBootException(ErrorCode.SNAPSHOT_WRITE_FAILED, "Snapshot 파일을 저장할 수 없습니다.")
                : new MapInBootException(ErrorCode.SNAPSHOT_WRITE_FAILED, "Snapshot 파일을 저장할 수 없습니다.", cause);
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private boolean isSupportedSchema(String version) {
        return "2".equals(version) || Snapshot.CURRENT_SCHEMA_VERSION.equals(version);
    }

    private record StoredSnapshot(Path path, Snapshot snapshot) {
    }
}
