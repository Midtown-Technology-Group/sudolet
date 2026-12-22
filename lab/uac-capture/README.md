# UAC capture lab aid

`Capture-LuaEvents.ps1` starts/stops an ETW trace for the
`Microsoft-Windows-LUA` provider on a **disposable offline Windows 11 VM**. It
is not for production or customer machines.

See [docs/UAC-VALIDATION.md](../../docs/UAC-VALIDATION.md) for the scenario
matrix, sanitization requirements, and fixture format. Raw ETL files and
identifying data stay local and must never be committed.
