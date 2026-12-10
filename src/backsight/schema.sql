CREATE TABLE IF NOT EXISTS events
(
    ts                 DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    event_id           String,
    event_type         LowCardinality(String),
    host               LowCardinality(String),
    user               LowCardinality(String),
    process_name       LowCardinality(String),
    process_path       String CODEC(ZSTD(3)),
    command_line       String CODEC(ZSTD(3)),
    parent_process_name LowCardinality(String),
    parent_process_path String CODEC(ZSTD(3)),
    parent_command_line String CODEC(ZSTD(3)),
    event_code         Int32,
    src_ip             String,
    dst_ip             String,
    dst_port           UInt16,
    dns_query          String CODEC(ZSTD(3)),
    file_path          String CODEC(ZSTD(3)),
    registry_key       String CODEC(ZSTD(3)),
    api_action         LowCardinality(String),
    api_service        LowCardinality(String),
    auth_result        LowCardinality(String),
    technique          LowCardinality(String),
    label              UInt8,
    scenario           LowCardinality(String),

    INDEX idx_command_line command_line TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4,
    INDEX idx_dns_query dns_query TYPE tokenbf_v1(8192, 3, 0) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (event_type, ts, event_id)
