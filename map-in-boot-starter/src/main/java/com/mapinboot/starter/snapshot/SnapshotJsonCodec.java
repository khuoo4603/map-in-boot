package com.mapinboot.starter.snapshot;

import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.snapshot.Snapshot;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

// Snapshot 전용 Jackson 3 JSON 변환
public class SnapshotJsonCodec {
    private final JsonMapper mapper;

    public SnapshotJsonCodec() {
        this(JsonMapper.builder().build());
    }

    public SnapshotJsonCodec(JsonMapper mapper) {
        if (mapper == null) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Snapshot JSON Mapper가 없습니다.");
        }
        this.mapper = mapper;
    }

    public String encode(Snapshot snapshot) {
        try {
            SnapshotAssembler.validateSnapshot(snapshot);
            return mapper.writeValueAsString(snapshot);
        } catch (MapInBootException exception) {
            throw exception;
        } catch (JacksonException exception) {
            throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Snapshot 직렬화에 실패했습니다.", exception);
        }
    }

    public Snapshot decode(String json) {
        if (json == null || json.isBlank()) {
            throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Snapshot JSON이 없습니다.");
        }
        try {
            JsonNode payload = mapper.readTree(json);
            if (payload == null || !payload.isObject()) {
                throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Snapshot JSON 구조가 올바르지 않습니다.");
            }
            if (!payload.has("schemaVersion") || !supportedSchema(payload.get("schemaVersion").asString())) {
                throw new MapInBootException(ErrorCode.UNSUPPORTED_SCHEMA, "지원하지 않는 Snapshot schemaVersion입니다.");
            }
            if (!payload.has("evidenceDisplayCodes") || !payload.get("evidenceDisplayCodes").isObject()) {
                throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Snapshot Evidence 표시 코드가 올바르지 않습니다.");
            }
            Snapshot snapshot = mapper.treeToValue(payload, Snapshot.class);
            SnapshotAssembler.validateSnapshot(snapshot);
            return snapshot;
        } catch (MapInBootException exception) {
            if (exception.getErrorCode() == ErrorCode.INVALID_SNAPSHOT
                    || exception.getErrorCode() == ErrorCode.UNSUPPORTED_SCHEMA) {
                throw exception;
            }
            throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Snapshot 구조 검증에 실패했습니다.", exception);
        } catch (RuntimeException exception) {
            throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Snapshot 역직렬화에 실패했습니다.", exception);
        }
    }

    private boolean supportedSchema(String version) {
        return "2".equals(version) || Snapshot.CURRENT_SCHEMA_VERSION.equals(version);
    }
}
