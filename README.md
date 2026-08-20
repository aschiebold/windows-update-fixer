# Windows Update fixer

Unsticks Windows Update when a feature / Insider update sits in Settings and never installs.

The case this was written for: **Windows 11 Insider Preview Feature Update** failing download with **0xC1900401** (`MOSETUP_E_UA_NO_PACKAGES_TO_DOWNLOAD`). A leftover UUP sandbox still had `windlp.state.xml` claiming CompDBs were expanded, but the CompDB files were gone. The planner then wrote an empty `ActionList.xml` and aborted.

## Run (Admin)

From an elevated PowerShell:

```powershell
cd path\to\windows-update-fixer
Set-ExecutionPolicy -Scope Process Bypass
.\Fix-WindowsUpdate.ps1
```

Or double-click `Fix-WindowsUpdate.cmd` (it prompts for elevation).

| Command | What it does |
| --- | --- |
| `.\Fix-WindowsUpdate.ps1` | Diagnose, delete **dirty UUP sandboxes only**, restart WU services, start scan/download |
| `.\Fix-WindowsUpdate.ps1 -DiagnoseOnly` | Print status. No changes |
| `.\Fix-WindowsUpdate.ps1 -ResetAll` | Full cache reset (`SoftwareDistribution` + `catroot2` renamed) |

Log: `windows-update-fixer.log` next to the script.

## When to use `-ResetAll`

Use the default run first. Switch to `-ResetAll` if:

- The update comes back with **0x8024200D** (payload incomplete / “need another download”)
- Targeted cleanup reports no dirty sandboxes but Settings is still stuck

A full reset throws away the local update cache. Windows will re-download whatever is still applicable.

## What “dirty sandbox” means

Under `C:\Windows\SoftwareDistribution\Download\<id>` a UUP session is treated as dirty if any of these are true:

- `windlp.state.xml` has `ErrorCode` `C1900401`
- `ActionList.xml` has zero packages in `<Downloads>`
- State says `CompDBsExpanded=1` but there are no CompDB files under `Metadata`
- Staging is marked done while expansion never completed

Those leftovers make the next Generate Download Request return **0xC1900401** in ~10 seconds instead of actually downloading.

## After it runs

1. Open **Settings → Windows Update**
2. Let the scan/download finish
3. Reboot when Windows asks

If it still fails, grab `C:\Windows\Logs\MoSetup\UpdateAgent.log` and the Windows Update operational log. A remaining 0xC1900401 after a clean sandbox is usually “this CompDB does not apply to this edition/build,” not a cache problem.
