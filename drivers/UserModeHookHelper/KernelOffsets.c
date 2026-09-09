#include "KernelOffsets.h"
#include "../../Shared/SharedMacroDef.h" // REG_PERSIST_REGPATH
// Exact per-build offsets table (generated); no ranges.
typedef struct _BUILD_OFFSETS {
	ULONG Build;
	ULONG Prot;
	ULONG SecSig;
	// add an inner structure for MitigationFlag and ACG
	struct __ACG_MitigationOffPos {
		ULONG mitigation_offset;
		UCHAR acg_pos;
		UCHAR acg_audit_pos;
	}_ACG_MitigationOffPos;
	ULONG Peb; // EPROCESS -> Peb pointer offset
} BUILD_OFFSETS;

typedef struct _FLT_FILTER_BUILD_OFFSETS {
	ULONG Build;
	ULONG FltFilterToOps; // FLT_FILTER* -> Operations pointer offset
} FLT_FILTER_BUILD_OFFSETS;

// Defined below; registry-backed config lookups (KernelOffsets / FltFilterOffsets).
static BOOLEAN KO_LookupConfiguredEproc(ULONG build, BUILD_OFFSETS* out);
static BOOLEAN KO_LookupConfiguredFlt(ULONG build, FLT_FILTER_BUILD_OFFSETS* out);

// All offsets come exclusively from the registry configuration written by
// UMController (KernelOffsets.txt -> HKLM\SOFTWARE\GIAO\UserModeHookHelper).
// No built-in static table: a missing/incomplete config is a hard failure.

BOOLEAN KO_GetEprocessOffsets(PEPROCESS_OFFSETS Offsets)
{
	if (!Offsets) return FALSE;
	DRIVERCTX_OSVER ver = DriverCtx_GetOsVersion();

	BUILD_OFFSETS cfg;
	if (!KO_LookupConfiguredEproc(ver.Build, &cfg)) {
		Log(L"no KernelOffsets config for build=%u (deploy KernelOffsets.txt next to UMController)\n", ver.Build);
		return FALSE;
	}

	static BOOLEAN s_loggedOnce = FALSE;
	if (!s_loggedOnce) {
		Log(L"get EPROCESS kernel structure offset from config successfully, build number=%u\n", ver.Build);
		s_loggedOnce = TRUE;
	}
	Offsets->ProtectionOffset = cfg.Prot;
	Offsets->SectionSignatureLevelOffset = cfg.SecSig;
	Offsets->ACG_MitigationOffPos.mitigation_offset = cfg._ACG_MitigationOffPos.mitigation_offset;
	Offsets->ACG_MitigationOffPos.acg_pos = cfg._ACG_MitigationOffPos.acg_pos;
	Offsets->ACG_MitigationOffPos.acg_audit_pos = cfg._ACG_MitigationOffPos.acg_audit_pos;
	Offsets->PebOffset = cfg.Peb;
	return TRUE;
}

// --- FLT_FILTER offset table (registry-config driven, see above) ---

NTSTATUS KO_GetFltFilterOffsets(PFLT_FILTER_OFFSETS Offsets)
{
	if (!Offsets) return STATUS_INVALID_PARAMETER;
	DRIVERCTX_OSVER ver = DriverCtx_GetOsVersion();

	FLT_FILTER_BUILD_OFFSETS cfg;
	if (!KO_LookupConfiguredFlt(ver.Build, &cfg)) {
		Log(L"no FltFilterOffsets config for build=%u (deploy KernelOffsets.txt next to UMController)\n", ver.Build);
		return STATUS_NOT_SUPPORTED;
	}

	if (cfg.FltFilterToOps == 0) {
		Log(L"FltFilterOffsets config has empty offset for build=%u\n", ver.Build);
		return STATUS_DRIVER_INTERNAL_ERROR;
	}

	Offsets->FltFilterToOps = cfg.FltFilterToOps;

	static BOOLEAN s_loggedOnce = FALSE;
	if (!s_loggedOnce) {
		Log(L"get FLT_FILTER kernel structure offset from config successfully, build number=%u\n", ver.Build);
		s_loggedOnce = TRUE;
	}
	return STATUS_SUCCESS;
}

// ============================================================
// 配置化 offsets：驱动从注册表读取 UMController 写入的 KernelOffsets.txt 内容。
// 注册表路径 = REG_PERSIST_REGPATH（HKLM\SOFTWARE\GIAO\UserModeHookHelper），
//   值 KernelOffsets   (REG_MULTI_SZ) 每行: build,Prot,SecSig,mit_offset,acg_pos,acg_audit_pos,Peb
//   值 FltFilterOffsets(REG_MULTI_SZ) 每行: build,FltFilterToOps
// 查询函数优先查注册表配置，未命中回退静态表。
// ============================================================

static NTSTATUS KO_QueryRegistryMultiSz(PCWSTR valueName, WCHAR** outData, ULONG* outSize)
{
	NTSTATUS status;
	UNICODE_STRING regPath, valueU;
	OBJECT_ATTRIBUTES oa;
	HANDLE hKey = NULL;
	PKEY_VALUE_PARTIAL_INFORMATION info = NULL;
	ULONG infoSize = 0;

	if (!valueName || !outData || !outSize) return STATUS_INVALID_PARAMETER;
	*outData = NULL;
	*outSize = 0;

	RtlInitUnicodeString(&regPath, REG_PERSIST_REGPATH);
	InitializeObjectAttributes(&oa, &regPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
	status = ZwOpenKey(&hKey, KEY_READ, &oa);
	if (!NT_SUCCESS(status)) return status;

	RtlInitUnicodeString(&valueU, valueName);

	// 先查所需大小
	status = ZwQueryValueKey(hKey, &valueU, KeyValuePartialInformation, NULL, 0, &infoSize);
	if (status != STATUS_BUFFER_TOO_SMALL && status != STATUS_SUCCESS) {
		ZwClose(hKey);
		return status;
	}

	info = (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePoolWithTag(PagedPool, infoSize, 'kf0K');
	if (!info) {
		ZwClose(hKey);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	status = ZwQueryValueKey(hKey, &valueU, KeyValuePartialInformation, info, infoSize, &infoSize);
	ZwClose(hKey);
	if (!NT_SUCCESS(status) || info->Type != REG_MULTI_SZ || info->DataLength < sizeof(WCHAR)) {
		ExFreePoolWithTag(info, 'kf0K');
		return status;
	}

	// 拷贝到独立缓冲返回（info->Data 指向 info 块内部，不能直接转移所有权，
	// 否则调用方拿到的是悬垂指针，且释放内部指针属非法释放）
	ULONG copyLen = info->DataLength;
	WCHAR* data = (WCHAR*)ExAllocatePoolWithTag(PagedPool, copyLen, 'kf0K');
	if (!data) {
		ExFreePoolWithTag(info, 'kf0K');
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	RtlCopyMemory(data, info->Data, copyLen);
	ExFreePoolWithTag(info, 'kf0K');
	*outData = data;
	*outSize = copyLen;
	return STATUS_SUCCESS;
}

// 跳过空白；解析 0x 前缀十六进制或十进制整数，成功返回 TRUE
static BOOLEAN KO_ParseUlong(const WCHAR** cursor, ULONG* out)
{
	const WCHAR* c = *cursor;
	while (*c == L' ' || *c == L'\t') c++;
	ULONG v = 0;
	BOOLEAN any = FALSE;
	if (c[0] == L'0' && (c[1] == L'x' || c[1] == L'X')) {
		c += 2;
		for (;;) {
			WCHAR ch = *c;
			int d = (ch >= L'0' && ch <= L'9') ? ch - L'0'
				: (ch >= L'a' && ch <= L'f') ? ch - L'a' + 10
				: (ch >= L'A' && ch <= L'F') ? ch - L'A' + 10 : -1;
			if (d < 0) break;
			v = (v << 4) | (ULONG)d;
			c++; any = TRUE;
		}
	}
	else {
		for (;;) {
			WCHAR ch = *c;
			if (ch < L'0' || ch > L'9') break;
			v = v * 10 + (ULONG)(ch - L'0');
			c++; any = TRUE;
		}
	}
	*cursor = c;
	if (out) *out = v;
	return any;
}

// 解析一行（逗号分隔），EPROCESS: build,Prot,SecSig,mit,acg_pos,acg_audit,Peb
static BOOLEAN KO_ParseEprocLine(const WCHAR* line, BUILD_OFFSETS* out)
{
	if (!line || !out) return FALSE;
	while (*line == L' ' || *line == L'\t') line++;
	if (*line == L'#' || *line == L';' || *line == L'/') return FALSE; // 注释行

	const WCHAR* c = line;
	ULONG vals[7];
	for (int i = 0; i < 7; ++i) {
		if (!KO_ParseUlong(&c, &vals[i])) return FALSE;
		while (*c == L' ' || *c == L'\t') c++;
		if (i < 6) {
			if (*c != L',') return FALSE;
			c++;
		}
	}
	out->Build = vals[0];
	out->Prot = vals[1];
	out->SecSig = vals[2];
	out->_ACG_MitigationOffPos.mitigation_offset = vals[3];
	out->_ACG_MitigationOffPos.acg_pos = (UCHAR)vals[4];
	out->_ACG_MitigationOffPos.acg_audit_pos = (UCHAR)vals[5];
	out->Peb = vals[6];
	return TRUE;
}

// 解析一行 FLT_FILTER: build,FltFilterToOps
static BOOLEAN KO_ParseFltLine(const WCHAR* line, FLT_FILTER_BUILD_OFFSETS* out)
{
	if (!line || !out) return FALSE;
	while (*line == L' ' || *line == L'\t') line++;
	if (*line == L'#' || *line == L';' || *line == L'/') return FALSE;

	const WCHAR* c = line;
	ULONG vals[2];
	for (int i = 0; i < 2; ++i) {
		if (!KO_ParseUlong(&c, &vals[i])) return FALSE;
		while (*c == L' ' || *c == L'\t') c++;
		if (i < 1) {
			if (*c != L',') return FALSE;
			c++;
		}
	}
	out->Build = vals[0];
	out->FltFilterToOps = vals[1];
	return TRUE;
}

static BOOLEAN KO_LookupConfiguredEproc(ULONG build, BUILD_OFFSETS* out)
{
	WCHAR* data = NULL;
	ULONG dataSize = 0;
	if (!NT_SUCCESS(KO_QueryRegistryMultiSz(L"KernelOffsets", &data, &dataSize))) return FALSE;
	if (!data) return FALSE;

	BOOLEAN found = FALSE;
	WCHAR* p = data;
	while (*p) {
		WCHAR* line = p;
		while (*p) p++;   // 找到行尾
		BUILD_OFFSETS cfg;
		if (line != p && KO_ParseEprocLine(line, &cfg) && cfg.Build == build) {
			*out = cfg;
			found = TRUE;
			break;
		}
		p++;              // 跳过一个 NULL
	}
	ExFreePoolWithTag(data, 'kf0K');
	return found;
}

static BOOLEAN KO_LookupConfiguredFlt(ULONG build, FLT_FILTER_BUILD_OFFSETS* out)
{
	WCHAR* data = NULL;
	ULONG dataSize = 0;
	if (!NT_SUCCESS(KO_QueryRegistryMultiSz(L"FltFilterOffsets", &data, &dataSize))) return FALSE;
	if (!data) return FALSE;

	BOOLEAN found = FALSE;
	WCHAR* p = data;
	while (*p) {
		WCHAR* line = p;
		while (*p) p++;
		FLT_FILTER_BUILD_OFFSETS cfg;
		if (line != p && KO_ParseFltLine(line, &cfg) && cfg.Build == build) {
			*out = cfg;
			found = TRUE;
			break;
		}
		p++;
	}
	ExFreePoolWithTag(data, 'kf0K');
	return found;
}
