# Function Index Format Reference

This document describes the format and purpose of `function_index.json`, a lightweight index used by AI agents to locate functions quickly without scanning hundreds of generated `.cpp` files or querying the SQLite database for basic metadata.

The index is generated **only when C++/report generation is enabled** (e.g., `--generate-cpp`) and at least one function exists in the `functions` table. It includes both functions with usable decompiled output and functions where decompilation failed.

---

## File Locations

The index is written into the per-module output directory:

- `{cpp_output_dir}/{module_name}/function_index.json`

`module_name` is derived from the input file name as `{stem}_{extension}` (extension without the dot), then sanitized with `CppGenerator.sanitize_filename()` (`::` -> `_`, non `[a-zA-Z0-9_.-]` replaced with `_`, truncated to 100 chars). For example: `kernel32.dll` -> `kernel32_dll`.

Output directory resolution:

- **`main.py` default**: if `--cpp-output-dir` is not provided, output goes to `{sqlite_db_dir}/extracted_raw_code/{module_name}/`.
- **`main.py` with `--cpp-output-dir`**: output goes to `{cpp_output_dir}/{module_name}/`.
- **`headless_batch_extractor.ps1`**: passes `--cpp-output-dir "{StorageDir}/extracted_code"`, so the index is written to `{StorageDir}/extracted_code/{module_name}/`.

---

## JSON Format (`function_index.json`)

The index maps each function name to the generated `.cpp` and `.asm` file(s) containing it, plus lightweight metadata (`address`, `function_id`, decompilation/assembly availability, FLIRT library flag, and optional library tag).

### JSON Schema

```json
{
  "<function_name>": {
    "address": "0x180009140",
    "files": ["string", ...],
    "asm_files": ["string", ...],
    "library": "WIL | STL | WRL | CRT | ETW/TraceLogging | null",
    "is_flirt_lib": false,
    "function_id": 123,
    "has_decompiled": true,
    "has_assembly": true
  }
}
```

### Field Details

- **`function_name` (object key)**: The extracted function name, matching `functions.function_name` from the analysis database. This includes C++ class methods (`Class::Method`), thunks, and demangled names when available.
- **`address`**: Hex start EA string (e.g., `"0x180009140"`) on Schema v3/v4 extractions (`null` or absent on v1/v2 indexes). Read via `get_address(entry)`.
- **`files`**: List of generated `.cpp` filenames containing the function. Files are located in the same directory as the index. Most functions appear in a single file (one-element list). Functions with the same demangled name across different grouping boundaries appear in multiple files. The list is empty (`[]`) when decompilation failed and no C++ output file exists. Read via `get_files(entry)`, `get_primary_file(entry)`, or `resolve_function_file(function_name, module_name, workspace_root=...)`.
- **`asm_files`**: (**v0.9.16**) List of generated `.asm` filenames containing the function's disassembly when `--generate-asm` is enabled (e.g., `["adhsvc_dll_standalone_group_3.asm"]` or `["adhsvc_dll_library_group_2.asm"]`; empty `[]` or absent when `--generate-asm` was disabled). Legacy indexes may store singular `asm_file`; runtime helpers `get_asm_files(entry)`, `get_primary_asm_file(entry)`, and `resolve_asm_file(function_name, module_name, workspace_root=...)` handle both `asm_files` and `asm_file`.
- **`library`**: Optional tag for known library/runtime boilerplate matched by name/mangled pattern:
  - `WIL` — Windows Implementation Library (`wil::`, `wistd::`, or mangled `@wil@@`, `@wistd@@`)
  - `STL` — C++ standard library (`std::`, `stdext::`, or mangled `@std@@`, `@stdext@@`)
  - `WRL` — Windows Runtime C++ Template Library (`Microsoft::WRL::`)
  - `CRT` — C/C++ runtime support (`__scrt_`, `__acrt_`, `_CRT_`)
  - `ETW/TraceLogging` — TraceLogging and ETW helpers (`_tlgWrite`, `TraceLoggingCorrelationVector::`)
  - `null` — No name-pattern library match (check `is_flirt_lib` as well; see `FLIRT_LIB` below)
- **`is_flirt_lib`**: (**v0.9.16**) Boolean flag (`true` when IDA's `FUNC_LIB` flag (`function_flags & 4`) marks the function as a FLIRT-identified static library routine, even when `library` is `null`).
- **Virtual `"FLIRT_LIB"` tag (`LIBRARY_TAGS`)**: Runtime helpers in `helpers.function_index` include `"FLIRT_LIB"` in `LIBRARY_TAGS`. `get_library_tag(entry)` returns `entry["library"]` when non-null, or synthesizes `"FLIRT_LIB"` when `is_flirt_lib(entry)` is `true`. Consequently, `is_library_function(entry)`, `is_application_function(entry)`, `filter_by_library(..., app_only=True)`, and `filter_application_functions()` automatically exclude FLIRT library functions alongside `WIL`/`STL`/`WRL`/`CRT`/`ETW/TraceLogging`.
- **`function_id`**: Integer primary key from `functions.function_id`. On v3/v4-fresh DBs this is a sequential id (`1..N`) and is **not** a start address; use `address` or `FunctionRecord.start_address` / `function_address` for the EA. On v1, `function_id` **is** the start EA.
- **Lookup vs index `function_id`:** The on-disk index value can be stale after a re-extract. `lookup_function.py`, `lookup_function()`, and `apply_db_function_ids()` overwrite `function_id` with the **DB-authoritative** id from the analysis database (or `null` when the name is missing or ambiguous). After a name hit, extract with `extract_function_data.py <db_path> --id <N> --json`. Do not treat the raw index id as ground truth. `apply_db_function_ids` resolves the module DB itself and does not read `db_path` off index entries.
- **`has_decompiled`**: Boolean flag. `true` means valid decompiled output passing `has_real_decompiled()` was available and the function was emitted to a `.cpp` file; `false` means decompilation failed (`DECOMPILATION_FAILURE_EXACT` / `DECOMPILATION_FAILURE_PREFIX`) or was unavailable.
- **`has_assembly`**: Boolean flag. `true` means `functions.assembly_code` was present for this function; `false` means no assembly listing was stored.

### Examples

```json
{
  "ADH_ENGINE_HANDLE_rundown": {
    "address": "0x180009140",
    "files": ["adhsvc_dll_standalone_group_1.cpp"],
    "asm_files": ["adhsvc_dll_standalone_group_3.asm"],
    "library": null,
    "is_flirt_lib": false,
    "function_id": 200,
    "has_decompiled": true,
    "has_assembly": true
  },
  "ATL::CAutoVectorPtr<ushort>::~CAutoVectorPtr<ushort>": {
    "address": "0x18000AE88",
    "files": ["adhsvc_dll_ATL_group_2.cpp"],
    "asm_files": ["adhsvc_dll_library_group_2.asm"],
    "library": null,
    "is_flirt_lib": true,
    "function_id": 255,
    "has_decompiled": true,
    "has_assembly": true
  },
  "wil::details_abi::ProcessLocalStorageData<...>::MakeAndInitialize": {
    "address": "0x1800024C0",
    "files": ["appinfo_dll_standalone_group_1.cpp"],
    "asm_files": ["appinfo_dll_standalone_group_1.asm"],
    "library": "WIL",
    "is_flirt_lib": false,
    "function_id": 37,
    "has_decompiled": true,
    "has_assembly": true
  },
  "SomeFailedFunc": {
    "address": "0x18000F100",
    "files": [],
    "asm_files": ["adhsvc_dll_standalone_group_4.asm"],
    "library": null,
    "is_flirt_lib": false,
    "function_id": 42,
    "has_decompiled": false,
    "has_assembly": true
  }
}
```

---

## Notes

- When a function name appears in multiple generated files (due to duplicate demangled names across grouping boundaries), all files are recorded in the `"files"` list and a warning is logged.
- Functions with failed or unavailable decompilation are still included with `"files": []` and `"has_decompiled": false` so agents can discover all database functions from the index alone.
- Rich function-level metadata such as signatures and xref details remains in the SQLite database and `file_info.json`.
