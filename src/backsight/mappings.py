"""Sigma field names → Backsight schema columns.

Sigma is backend-agnostic: a rule says ``Image``, not ``process_path``. This
map is the contract between the rule corpus and our normalized table. Adding a
new telemetry source means extending this file, not rewriting rules.
"""

from __future__ import annotations

import re

from .errors import CompileError
from .schema import COLUMN_TYPES

FIELD_MAP: dict[str, str] = {
    # Windows process creation / Sysmon
    "Image": "process_path",
    "ProcessImage": "process_path",
    "NewProcessName": "process_path",
    "ParentImage": "parent_process_path",
    "ParentProcessName": "parent_process_path",
    "OriginalFileName": "process_name",
    "ImageFileName": "process_name",
    "CommandLine": "command_line",
    "ProcessCommandLine": "command_line",
    "ParentCommandLine": "parent_command_line",
    # Identity
    "User": "user",
    "UserName": "user",
    "AccountName": "user",
    "SubjectUserName": "user",
    "TargetUserName": "user",
    "userIdentity.arn": "user",
    "userIdentity.userName": "user",
    "userIdentity.sessionContext.sessionIssuer.userName": "user",
    "requestParameters.userName": "user",
    # Windows event log
    "EventID": "event_code",
    "Channel": "event_type",
    # Files / registry
    "TargetFilename": "file_path",
    "FileName": "file_path",
    "ImagePath": "file_path",
    "TargetObject": "registry_key",
    "RegistryKey": "registry_key",
    # Network
    "DestinationIp": "dst_ip",
    "DestIp": "dst_ip",
    "DestinationPort": "dst_port",
    "DestPort": "dst_port",
    "SourceIp": "src_ip",
    "SourceIpAddress": "src_ip",
    # DNS
    "QueryName": "dns_query",
    "Query": "dns_query",
    # Cloud (CloudTrail-style)
    "eventName": "api_action",
    "eventSource": "api_service",
    "eventType": "event_type",
    # Host
    "host": "host",
    "hostname": "host",
    "Computer": "host",
    "ComputerName": "host",
}

# Sigma `logsource` → our `event_type`. Category wins over product/service.
CATEGORY_TO_EVENT_TYPE: dict[str, str] = {
    "process_creation": "process_start",
    "process_creation_windows": "process_start",
    "network_connection": "network_conn",
    "dns": "dns_query",
    "dns_query": "dns_query",
    "file_event": "file_event",
    "file_creation": "file_event",
    "file_change": "file_event",
    "registry_event": "registry_event",
    "registry_set": "registry_event",
    "authentication": "auth",
    "account_creation": "auth",
    "cloud": "cloud_api",
}

PRODUCT_SERVICE_TO_EVENT_TYPE: dict[tuple[str, str], str] = {
    ("windows", "security"): "auth",
    ("aws", "cloudtrail"): "cloud_api",
    ("azure", "signinlogs"): "auth",
    ("okta", "okta"): "auth",
    ("m365", "audit"): "auth",
}

SERVICE_TO_EVENT_TYPE: dict[str, str] = {
    "cloudtrail": "cloud_api",
    "signinlogs": "auth",
}


def resolve_field(field: str) -> str:
    """Map a Sigma field name to a column, or explain how to fix it."""

    key = field.strip()
    if key in FIELD_MAP:
        return FIELD_MAP[key]
    if key in COLUMN_TYPES:
        return key

    # Accept snake_case spellings of mapped fields (e.g. "event_id").
    snake = re.sub(r"(?<!^)(?=[A-Z])", "_", key).replace(".", "_").lower()
    if snake in COLUMN_TYPES:
        return snake

    raise CompileError(
        f"unmapped Sigma field {key!r}. Add it to FIELD_MAP in mappings.py "
        f"or use one of the columns: {', '.join(sorted(COLUMN_TYPES))}"
    )


def resolve_logsource(logsource: dict) -> str | None:
    """Infer the event_type a rule targets, if the logsource is recognizable."""

    if not isinstance(logsource, dict):
        return None

    category = str(logsource.get("category", "")).lower()
    if category in CATEGORY_TO_EVENT_TYPE:
        return CATEGORY_TO_EVENT_TYPE[category]

    product = str(logsource.get("product", "")).lower()
    service = str(logsource.get("service", "")).lower()

    if (product, service) in PRODUCT_SERVICE_TO_EVENT_TYPE:
        return PRODUCT_SERVICE_TO_EVENT_TYPE[(product, service)]

    if service in SERVICE_TO_EVENT_TYPE:
        return SERVICE_TO_EVENT_TYPE[service]

    return None
