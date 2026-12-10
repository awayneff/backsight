"""The normalized event schema.

Every dataset is flattened into this one wide table. Confidence is more
important than completeness here: keeping hot fields as real columns makes
Sigma field mapping explicit and lets ClickHouse use its columnar layout well.
"""

COLUMNS: tuple[str, ...] = (
    "ts",
    "event_id",
    "event_type",
    "host",
    "user",
    "process_name",
    "process_path",
    "command_line",
    "parent_process_name",
    "parent_process_path",
    "parent_command_line",
    "event_code",
    "src_ip",
    "dst_ip",
    "dst_port",
    "dns_query",
    "file_path",
    "registry_key",
    "api_action",
    "api_service",
    "auth_result",
    "technique",
    "label",
    "scenario",
)

COLUMN_TYPES: dict[str, str] = {
    "ts": "datetime",
    "event_id": "string",
    "event_type": "string",
    "host": "string",
    "user": "string",
    "process_name": "string",
    "process_path": "string",
    "command_line": "string",
    "parent_process_name": "string",
    "parent_process_path": "string",
    "parent_command_line": "string",
    "event_code": "int",
    "src_ip": "string",
    "dst_ip": "string",
    "dst_port": "int",
    "dns_query": "string",
    "file_path": "string",
    "registry_key": "string",
    "api_action": "string",
    "api_service": "string",
    "auth_result": "string",
    "technique": "string",
    "label": "int",
    "scenario": "string",
}

NUMERIC_COLUMNS: frozenset[str] = frozenset({"event_code", "dst_port", "label"})

EVENT_TYPES: tuple[str, ...] = (
    "process_start",
    "network_conn",
    "dns_query",
    "auth",
    "cloud_api",
    "file_event",
    "registry_event",
)
