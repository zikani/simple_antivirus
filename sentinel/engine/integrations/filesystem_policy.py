"""File-system minifilter operation contract matrix (audit-first, TOCTOU-safe).

Documents the exact callback class, IRQL ceiling, paging I/O handling,
reparse-point / ADS policy, timeout fallback, and validation truth for each
Windows minifilter / kernel-event operation registered by
``native/sentinel_minifilter/src/minifilter.c``.

Default operating mode is strictly ``audit_only``; validation status remains
``implemented_not_validated`` until live Windows WDK/HLK/VM evidence exists.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any

FILESYSTEM_POLICY_VERSION = "1.0.0"


class FilesystemOperation(str, Enum):
    CREATE = "create"
    WRITE = "write"
    SET_INFORMATION = "set_information"
    RENAME = "rename"
    DELETE = "delete"
    CLEANUP = "cleanup"
    IMAGE_EXEC = "image_exec"


@dataclass(frozen=True)
class FilesystemOperationContract:
    """Explicit contract row for a single file-system or image-load callback."""

    operation: str
    irp_major_function: str
    pre_post_callbacks: tuple[str, ...]
    irql_limit: str
    paging_io_behavior: str
    reparse_and_ads_policy: str
    timeout_fallback: str
    toctou_mitigation: str
    network_volume_policy: str
    default_mode: str = "audit_only"
    block_capable: bool = False
    callback_validation_status: str = "implemented_not_validated"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["pre_post_callbacks"] = list(self.pre_post_callbacks)
        return data


FILESYSTEM_OPERATION_CONTRACTS: tuple[FilesystemOperationContract, ...] = (
    FilesystemOperationContract(
        operation=FilesystemOperation.CREATE.value,
        irp_major_function="IRP_MJ_CREATE",
        pre_post_callbacks=("SentinelPreCreate", "SentinelPostCreate"),
        irql_limit="APC_LEVEL",
        paging_io_behavior="skip_paging_files_and_paging_io",
        reparse_and_ads_policy="resolve_final_normalized_name_flag_reparse_and_ads",
        timeout_fallback="fail_open_audit_log_only",
        toctou_mitigation="capture_volume_serial_file_id_size_mtime_at_post_create",
        network_volume_policy="bounded_metadata_only_no_blocking_wait",
        default_mode="audit_only",
        block_capable=True,
    ),
    FilesystemOperationContract(
        operation=FilesystemOperation.WRITE.value,
        irp_major_function="IRP_MJ_WRITE",
        pre_post_callbacks=("SentinelPreWrite",),
        irql_limit="APC_LEVEL",
        paging_io_behavior="skip_paging_files_and_above_apc_level",
        reparse_and_ads_policy="self_defense_protected_path_check_on_normalized_name",
        timeout_fallback="fail_open_audit_log_except_self_defense_in_enforce_mode",
        toctou_mitigation="revalidate_file_identity_before_user_mode_verdict_commit",
        network_volume_policy="audit_only_skip_synchronous_content_scan",
        default_mode="audit_only",
        block_capable=True,
    ),
    FilesystemOperationContract(
        operation=FilesystemOperation.SET_INFORMATION.value,
        irp_major_function="IRP_MJ_SET_INFORMATION",
        pre_post_callbacks=("SentinelPreSetInformation", "SentinelPostSetInformation"),
        irql_limit="APC_LEVEL",
        paging_io_behavior="skip_paging_files_and_above_apc_level",
        reparse_and_ads_policy="inspect_info_class_and_target_stream_normalized_name",
        timeout_fallback="fail_open_audit_log_only",
        toctou_mitigation="capture_pre_and_post_identity_on_metadata_mutation",
        network_volume_policy="audit_only_no_synchronous_wait",
        default_mode="audit_only",
        block_capable=True,
    ),
    FilesystemOperationContract(
        operation=FilesystemOperation.RENAME.value,
        irp_major_function="IRP_MJ_SET_INFORMATION (FileRenameInformation/Ex)",
        pre_post_callbacks=("SentinelPreSetInformation", "SentinelPostSetInformation"),
        irql_limit="APC_LEVEL",
        paging_io_behavior="skip_paging_files_and_above_apc_level",
        reparse_and_ads_policy="normalize_both_source_and_destination_paths_and_ads",
        timeout_fallback="fail_open_audit_log_only",
        toctou_mitigation="record_rename_flag_and_invalidate_cached_path_identity",
        network_volume_policy="audit_only_preserve_volume_serial_and_file_id",
        default_mode="audit_only",
        block_capable=True,
    ),
    FilesystemOperationContract(
        operation=FilesystemOperation.DELETE.value,
        irp_major_function="IRP_MJ_SET_INFORMATION (FileDispositionInformation/Ex)",
        pre_post_callbacks=("SentinelPreSetInformation", "SentinelPostSetInformation"),
        irql_limit="APC_LEVEL",
        paging_io_behavior="skip_paging_files_and_above_apc_level",
        reparse_and_ads_policy="check_normalized_path_and_self_defense_target_list",
        timeout_fallback="fail_open_audit_log_except_self_defense_in_enforce_mode",
        toctou_mitigation="recheck_disposition_and_file_id_before_audit_emit",
        network_volume_policy="audit_only_no_synchronous_wait",
        default_mode="audit_only",
        block_capable=True,
    ),
    FilesystemOperationContract(
        operation=FilesystemOperation.CLEANUP.value,
        irp_major_function="IRP_MJ_CLEANUP",
        pre_post_callbacks=("SentinelPostCleanup",),
        irql_limit="PASSIVE_LEVEL",
        paging_io_behavior="skip_paging_files_and_non_dirty_handles",
        reparse_and_ads_policy="emit_stream_handle_summary_without_reparse_chase",
        timeout_fallback="async_audit_queue_drop_counter_on_pressure",
        toctou_mitigation="async_scan_revalidates_volume_serial_file_id_and_sha256",
        network_volume_policy="bounded_async_metadata_only",
        default_mode="audit_only",
        block_capable=False,
    ),
    FilesystemOperationContract(
        operation=FilesystemOperation.IMAGE_EXEC.value,
        irp_major_function="PsSetLoadImageNotifyRoutineEx",
        pre_post_callbacks=("SentinelImageLoadNotify",),
        irql_limit="PASSIVE_LEVEL",
        paging_io_behavior="not_applicable_image_section_mapping",
        reparse_and_ads_policy="prefer_canonical_file_object_name_reject_symlink_escape",
        timeout_fallback="async_user_mode_inspection_never_block_loader_lock",
        toctou_mitigation="bind_image_event_to_process_generation_pid_create_time_100ns",
        network_volume_policy="async_metadata_and_reputation_only",
        default_mode="audit_only",
        block_capable=False,
    ),
)


def get_filesystem_operation_contracts() -> list[dict[str, Any]]:
    """Return the machine-readable minifilter / file-system operation contract matrix."""
    return [c.to_dict() for c in FILESYSTEM_OPERATION_CONTRACTS]


__all__ = [
    "FILESYSTEM_OPERATION_CONTRACTS",
    "FILESYSTEM_POLICY_VERSION",
    "FilesystemOperation",
    "FilesystemOperationContract",
    "get_filesystem_operation_contracts",
]
