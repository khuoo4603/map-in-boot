package com.mapinboot.starter.autoconfigure;

import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.snapshot.Snapshot;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureAssembler;
import com.mapinboot.starter.snapshot.LocalSnapshotStore;
import com.mapinboot.starter.snapshot.SnapshotAssembler;
import com.mapinboot.starter.snapshot.SnapshotJsonCodec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MapInBootAutoConfigurationTest {
    @TempDir
    Path tempDirectory;

    @Test
    void savesSnapshotUnderBuildOutputForGradleProject() throws Exception {
        Path project = Files.createDirectory(tempDirectory.resolve("gradle"));
        Files.writeString(project.resolve("build.gradle"), "plugins {}");

        assertStored(project, new MapInBootProperties.Snapshot(), Path.of("build", "mapinboot-data", "snapshots"));
    }

    @Test
    void savesSnapshotUnderTargetForMavenProject() throws Exception {
        Path project = Files.createDirectory(tempDirectory.resolve("maven"));
        Files.writeString(project.resolve("pom.xml"), "<project/>");

        assertStored(project, new MapInBootProperties.Snapshot(), Path.of("target", "mapinboot-data", "snapshots"));
    }

    @Test
    void preservesFallbackForUnidentifiedAndConflictingProjectRoots() throws Exception {
        Path unidentified = Files.createDirectory(tempDirectory.resolve("jar"));
        assertStored(unidentified, new MapInBootProperties.Snapshot(), Path.of("mapinboot-data", "snapshots"));

        Path conflicting = Files.createDirectory(tempDirectory.resolve("conflicting"));
        Files.writeString(conflicting.resolve("build.gradle.kts"), "plugins {}");
        Files.writeString(conflicting.resolve("pom.xml"), "<project/>");
        assertStored(conflicting, new MapInBootProperties.Snapshot(), Path.of("mapinboot-data", "snapshots"));
    }

    @Test
    void explicitPathsAlwaysWinIncludingThePreviousDefault() throws Exception {
        Path project = Files.createDirectory(tempDirectory.resolve("explicit"));
        Files.writeString(project.resolve("build.gradle"), "plugins {}");

        MapInBootProperties.Snapshot previousDefault = new MapInBootProperties.Snapshot();
        previousDefault.setDirectory("./mapinboot-data/snapshots");
        assertStored(project, previousDefault, Path.of("mapinboot-data", "snapshots"));

        Path absolute = tempDirectory.resolve("custom-snapshots").toAbsolutePath();
        MapInBootProperties.Snapshot custom = new MapInBootProperties.Snapshot();
        custom.setDirectory(absolute.toString());
        assertStored(project, custom, absolute);
    }

    @Test
    void absentDirectoryRemainsUnconfiguredAndBlankDirectoryIsRejected() {
        MapInBootProperties.Snapshot defaults = new MapInBootProperties.Snapshot();
        assertFalse(defaults.isDirectoryConfigured());
        assertEquals("./mapinboot-data/snapshots", defaults.getDirectory());

        defaults.setDirectory(" ");
        assertTrue(defaults.isDirectoryConfigured());
        MapInBootProperties properties = new MapInBootProperties();
        properties.getSnapshot().setDirectory(" ");
        assertEquals(com.mapinboot.core.common.error.ErrorCode.INVALID_CONFIG,
                org.junit.jupiter.api.Assertions.assertThrows(
                        com.mapinboot.core.common.error.MapInBootException.class, properties::afterPropertiesSet)
                        .getErrorCode());
        properties.getSnapshot().setDirectory(null);
        assertEquals(com.mapinboot.core.common.error.ErrorCode.INVALID_CONFIG,
                org.junit.jupiter.api.Assertions.assertThrows(
                        com.mapinboot.core.common.error.MapInBootException.class, properties::afterPropertiesSet)
                        .getErrorCode());
    }

    @Test
    void environmentVariableBindsAsAnExplicitPath() throws Exception {
        String directory = tempDirectory.resolve("environment-snapshots").toString();
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new SystemEnvironmentPropertySource(
                "test-environment", Map.of("MAPINBOOT_SNAPSHOT_DIRECTORY", directory)));
        MapInBootProperties.Snapshot snapshot = Binder.get(environment)
                .bind("mapinboot.snapshot", Bindable.of(MapInBootProperties.Snapshot.class))
                .orElseThrow(IllegalStateException::new);
        assertEquals(directory, snapshot.getDirectory());
        assertTrue(snapshot.isDirectoryConfigured());
        assertStored(tempDirectory, snapshot, Path.of(directory));
    }

    private void assertStored(Path project, MapInBootProperties.Snapshot settings, Path expectedRelativeOrAbsolute)
            throws Exception {
        Path configuredPath = MapInBootAutoConfiguration.resolveSnapshotDirectory(settings, project);
        Path expected = expectedRelativeOrAbsolute.isAbsolute()
                ? expectedRelativeOrAbsolute : project.resolve(expectedRelativeOrAbsolute);
        Path actual = configuredPath.isAbsolute() ? configuredPath : project.resolve(configuredPath);
        assertEquals(expected.normalize(), actual.normalize());

        new LocalSnapshotStore(actual, 7, new SnapshotJsonCodec()).save(snapshot(), false).orElseThrow();
        try (var files = Files.list(actual)) {
            assertEquals(1, files.filter(path -> path.getFileName().toString()
                    .matches("snapshot-[0-9a-fA-F-]{36}\\.json")).count());
        }
    }

    private Snapshot snapshot() {
        Evidence evidence = new Evidence("evidence", EvidenceSource.DECLARATION, "test://endpoint", "Endpoint");
        Fact fact = new Fact("fact", "ENDPOINT_MAPPING", "endpoint",
                Map.of("httpMethod", "GET", "path", "/health", "handler", "HealthController#health"),
                List.of(evidence.id()));
        CollectionReport collection = new CollectionReport(List.of(fact), List.of(evidence),
                Map.of("collector", AnalysisStatus.READY), List.of());
        AnalysisReport analysis = new AnalysisReport(collection, List.of(), List.of(evidence),
                Map.of("analyzer", AnalysisStatus.READY), List.of());
        return new SnapshotAssembler(List.of()).assemble(analysis, "service", "instance", "test",
                RuntimeArchitectureAssembler.unknown());
    }

}
