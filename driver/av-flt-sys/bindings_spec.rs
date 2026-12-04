// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
// What bindgen generates (included by build.rs): header text, allowlists and the target version.
// Kept in its own file so the list is reviewed in one place.

/// `NTDDI_VERSION` of the oldest supported target, Windows 10 2004..22H2 (`NTDDI_WIN10_VB`): the
/// headers then hide every API that the test VM (Windows 10 22H2, D-17) does not export.
const NTDDI_WIN10_VB: &str = "0x0A000008";

/// Header text handed to bindgen. The `static const` copies turn function-like or cast macros
/// that bindgen cannot evaluate (`((UCHAR)-1)`, version macros that depend on `NTDDI_VERSION`)
/// into typed constants evaluated by clang, so no value is copied from the headers by hand. Process
/// access rights other than `PROCESS_DUP_HANDLE` are user-mode (`winnt.h`) definitions:
/// `av-driver-logic` defines them, and `av-driver` checks the ones the kernel headers also
/// define against these copies at compile time.
const HEADER: &str = r"#include <fltKernel.h>
static const UCHAR OPENAV_IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION = IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION;
static const UCHAR OPENAV_IRP_MJ_OPERATION_END = IRP_MJ_OPERATION_END;
static const USHORT OPENAV_FLT_REGISTRATION_VERSION = FLT_REGISTRATION_VERSION;
static const USHORT OPENAV_OB_FLT_REGISTRATION_VERSION = OB_FLT_REGISTRATION_VERSION;
static const ULONG OPENAV_FLT_PORT_ALL_ACCESS = FLT_PORT_ALL_ACCESS;
static const NTSTATUS OPENAV_STATUS_SUCCESS = STATUS_SUCCESS;
static const NTSTATUS OPENAV_STATUS_ACCESS_DENIED = STATUS_ACCESS_DENIED;
static const NTSTATUS OPENAV_STATUS_TIMEOUT = STATUS_TIMEOUT;
static const NTSTATUS OPENAV_STATUS_FLT_DO_NOT_ATTACH = STATUS_FLT_DO_NOT_ATTACH;
static const NTSTATUS OPENAV_STATUS_INVALID_PARAMETER = STATUS_INVALID_PARAMETER;
static const NTSTATUS OPENAV_STATUS_BUFFER_TOO_SMALL = STATUS_BUFFER_TOO_SMALL;
static const NTSTATUS OPENAV_STATUS_PORT_DISCONNECTED = STATUS_PORT_DISCONNECTED;
static const NTSTATUS OPENAV_STATUS_INSUFFICIENT_RESOURCES = STATUS_INSUFFICIENT_RESOURCES;
static const NTSTATUS OPENAV_STATUS_CONNECTION_COUNT_LIMIT = STATUS_CONNECTION_COUNT_LIMIT;
static const NTSTATUS OPENAV_STATUS_BUFFER_OVERFLOW = STATUS_BUFFER_OVERFLOW;
static const NTSTATUS OPENAV_STATUS_INVALID_DEVICE_REQUEST = STATUS_INVALID_DEVICE_REQUEST;
static const NTSTATUS OPENAV_STATUS_IO_TIMEOUT = STATUS_IO_TIMEOUT;
static const ULONG64 OPENAV_POOL_FLAG_PAGED = POOL_FLAG_PAGED;
static const ULONG64 OPENAV_POOL_FLAG_NON_PAGED = POOL_FLAG_NON_PAGED;
static const ULONG OPENAV_MM_COPY_MEMORY_VIRTUAL = MM_COPY_MEMORY_VIRTUAL;
static const ULONG OPENAV_OBJ_KERNEL_HANDLE = OBJ_KERNEL_HANDLE;
static const ULONG OPENAV_OBJ_CASE_INSENSITIVE = OBJ_CASE_INSENSITIVE;
static const KPROCESSOR_MODE OPENAV_KERNEL_MODE = KernelMode;
static const UCHAR OPENAV_IRP_MJ_CREATE = IRP_MJ_CREATE;
static const UCHAR OPENAV_IRP_MJ_WRITE = IRP_MJ_WRITE;
static const UCHAR OPENAV_IRP_MJ_SET_INFORMATION = IRP_MJ_SET_INFORMATION;
static const ULONG OPENAV_IRP_PAGING_IO = IRP_PAGING_IO;
static const ULONG OPENAV_IRP_SYNCHRONOUS_PAGING_IO = IRP_SYNCHRONOUS_PAGING_IO;
static const ULONG OPENAV_FILE_WRITE_DATA = FILE_WRITE_DATA;
static const ULONG OPENAV_FILE_APPEND_DATA = FILE_APPEND_DATA;
static const ULONG OPENAV_FILE_WRITE_EA = FILE_WRITE_EA;
static const ULONG OPENAV_FILE_WRITE_ATTRIBUTES = FILE_WRITE_ATTRIBUTES;
static const ULONG OPENAV_DELETE = DELETE;
static const ULONG OPENAV_WRITE_DAC = WRITE_DAC;
static const ULONG OPENAV_WRITE_OWNER = WRITE_OWNER;
static const ULONG OPENAV_MAXIMUM_ALLOWED = MAXIMUM_ALLOWED;
static const ULONG OPENAV_GENERIC_ALL = GENERIC_ALL;
static const ULONG OPENAV_GENERIC_WRITE = GENERIC_WRITE;
static const ULONG OPENAV_FILE_OPEN = FILE_OPEN;
static const ULONG OPENAV_FILE_DELETE_ON_CLOSE = FILE_DELETE_ON_CLOSE;
static const ULONG OPENAV_PROCESS_DUP_HANDLE = PROCESS_DUP_HANDLE;
static const ULONG OPENAV_THREAD_TERMINATE = THREAD_TERMINATE;
static const ULONG OPENAV_THREAD_SUSPEND_RESUME = THREAD_SUSPEND_RESUME;
static const ULONG OPENAV_THREAD_SET_CONTEXT = THREAD_SET_CONTEXT;
static const ULONG OPENAV_THREAD_SET_INFORMATION = THREAD_SET_INFORMATION;
static const ULONG OPENAV_THREAD_SET_LIMITED_INFORMATION = THREAD_SET_LIMITED_INFORMATION;
";

/// Kernel functions the driver calls. An allowlist keeps the bindings (and the review surface)
/// small; the types they use are pulled in transitively.
const FUNCTIONS: &[&str] = &[
    "FltRegisterFilter",
    "FltStartFiltering",
    "FltUnregisterFilter",
    "FltBuildDefaultSecurityDescriptor",
    "FltFreeSecurityDescriptor",
    "FltCreateCommunicationPort",
    "FltCloseCommunicationPort",
    "FltCloseClientPort",
    "FltSendMessage",
    "FltGetFileNameInformation",
    "FltReleaseFileNameInformation",
    "FltQueryInformationFile",
    "FltGetRequestorProcessId",
    "FltGetRequestorProcess",
    "PsGetProcessCreateTimeQuadPart",
    "FltGetVolumeProperties",
    "ExAllocatePool2",
    "ExFreePoolWithTag",
    "MmCopyMemory",
    "ObRegisterCallbacks",
    "ObUnRegisterCallbacks",
    "PsSetCreateProcessNotifyRoutineEx",
    "PsGetCurrentProcessId",
    "PsGetProcessId",
    "PsGetThreadProcessId",
    "PsGetCurrentProcess",
    "IoGetCurrentProcess",
    "RtlInitUnicodeString",
    "KeBugCheckEx",
    "KeQueryInterruptTimePrecise",
    "CmRegisterCallbackEx",
    "CmUnRegisterCallback",
    "CmCallbackGetKeyObjectIDEx",
    "CmCallbackReleaseKeyObjectIDEx",
    "ExGetPreviousMode",
];

/// Types the driver names directly besides those reached through `FUNCTIONS`.
const TYPES: &[&str] = &[
    "_FLT_CALLBACK_DATA",
    "_FLT_IO_PARAMETER_BLOCK",
    "_FLT_PARAMETERS",
    "_FLT_RELATED_OBJECTS",
    "_FLT_OPERATION_REGISTRATION",
    "_FLT_REGISTRATION",
    "_FLT_PREOP_CALLBACK_STATUS",
    "_FLT_POSTOP_CALLBACK_STATUS",
    "_FLT_FILESYSTEM_TYPE",
    "_FS_FILTER_SECTION_SYNC_TYPE",
    "_OB_CALLBACK_REGISTRATION",
    "_OB_OPERATION_REGISTRATION",
    "_OB_PRE_OPERATION_INFORMATION",
    "_PS_CREATE_NOTIFY_INFO",
    "_FILE_ID_INFORMATION",
    "_FILE_INFORMATION_CLASS",
    "_DEVICE_TYPE",
    "_FLT_FILE_NAME_INFORMATION",
    "_OBJECT_ATTRIBUTES",
    "_MM_COPY_ADDRESS",
    "_FLT_VOLUME_PROPERTIES",
    "_REG_NOTIFY_CLASS",
    "_IO_SECURITY_CONTEXT",
];

/// Variables (macros with plain literal values, and the `OPENAV_*` copies above).
const VARS: &[&str] = &[
    "OPENAV_.*",
    "FLTFL_CALLBACK_DATA_.*",
    "FLTFL_INSTANCE_SETUP_.*",
    "FLTFL_INSTANCE_TEARDOWN_.*",
    "FLTFL_FILTER_UNLOAD_.*",
    "FLTFL_REGISTRATION_.*",
    "FLTFL_OPERATION_REGISTRATION_.*",
    "FLT_FILE_NAME_.*",
    "FILE_DEVICE_.*",
    "FILE_REMOVABLE_MEDIA",
    "OB_OPERATION_HANDLE_.*",
    "SEC_IMAGE",
    "PAGE_EXECUTE.*",
];
