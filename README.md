# Share Folder Migration (HTA)

Local Windows tool to prepare and complete **share folder permission migration**:

1. List non-admin SMB shares  
2. View **SMB share** and **NTFS folder** permissions  
3. Export permissions to **JSON**  
4. Import JSON and apply to **existing** target shares via editable **name** and **path** mapping  

## Requirements

- Windows 8 / Server 2012 or later (SMB PowerShell cmdlets)
- **Run as Administrator** for full read/apply
- PowerShell 5.1+
- HTA host (built-in on Windows)

## Files

| File | Role |
|------|------|
| `Run-AsAdmin.cmd` | Elevate and launch the HTA via `mshta.exe` |
| `ShareMigration.hta` | UI (list / export / import / log) |
| `scripts/Get-Shares.ps1` | Enumerate shares + SMB + NTFS |
| `scripts/Set-SharePermissions.ps1` | Apply permissions from JSON payload |

## How to run

1. Prefer **`Run-AsAdmin.cmd`** (double-click) — elevates and starts the UI via `mshta.exe`.  
   - Or open the HTA and click **Relaunch as Administrator** in the header.  
   - Or from an elevated prompt: `mshta.exe "%CD%\ShareMigration.hta"`.  
2. Confirm the header badge shows **Administrator** (not “Not elevated”).  
3. Open the **Shares** tab → **Refresh shares**.  
4. Select a row to inspect SMB and NTFS ACLs.

> **Notes**
> - On some Windows builds, `.hta` has no default app association. Always launch through `mshta.exe` (as `Run-AsAdmin.cmd` does).  
> - Close any old Share Migration windows before elevating, or use **Relaunch as Administrator**, so you are not looking at a leftover non-elevated UI.

### Export

1. On **Shares**, optionally check the shares to include (none selected = all).  
2. **Export** tab → choose Include SMB / NTFS → **Export JSON...**.  

### Import (including another host / different paths)

1. On the **source** host: export JSON.  
2. Copy the JSON to the **target** host (tool is local-only; run it on the machine that owns the shares).  
3. Create target shares on that machine first (names/paths may differ from source, e.g. `D:\Data` → `E:\Shares\Data`).  
4. **Import** tab → **Load JSON...**.  
5. Edit **Target share name** (or **Auto-map same names**).  
6. Edit **Target path (NTFS)** if the folder differs from the source path, or leave blank and **Validate** to fill from the share.  
7. **Validate targets** — need **Share OK** and **Path OK**. A note appears if NTFS path ≠ share path (allowed; SMB still uses the share name).  
8. Choose Apply SMB / NTFS, Replace vs Merge, and leave **Dry-run** checked for a rehearsal.  
9. **Apply permissions**. Uncheck Dry-run only when ready to write.

| Apply area | Uses |
|------------|------|
| **SMB** | Target **share name** (share must exist) |
| **NTFS** | Target **path** (folder must exist); may differ from the share’s path if you override it |

## JSON shape (version 1)

```json
{
  "exportedAt": "2026-12-29T12:00:00.0000000+00:00",
  "computerName": "SERVER1",
  "version": 1,
  "shares": [
    {
      "name": "Data",
      "path": "D:\\Data",
      "description": "",
      "smbPermissions": [
        {
          "account": "DOMAIN\\Group",
          "accessRight": "Full",
          "accessControlType": "Allow"
        }
      ],
      "ntfsPermissions": [
        {
          "account": "DOMAIN\\Group",
          "rights": "Modify, Synchronize",
          "inheritance": "ContainerInherit, ObjectInherit",
          "propagation": "None",
          "type": "Allow",
          "isInherited": false
        }
      ],
      "ntfsSddl": "O:BAG:D:..."
    }
  ]
}
```

## Apply modes

| Area | Replace | Merge |
|------|---------|--------|
| **SMB** | Revoke existing share ACEs, then grant from JSON | Add missing ACEs only |
| **NTFS** | Set folder ACL from exported **SDDL** | Add explicit (non-inherited) ACEs from the list |

**Replace + SDDL** is preferred for faithful NTFS migration.

## Safety notes

- Local machine only — no remote hosts (export on source, import on target).  
- Target **share** and **folder** must already exist; the tool does not create them.  
- Target path may differ from the exported source path (common when migrating hosts/drives).  
- Domain accounts must resolve on the target PC.  
- Dry-run first. Replace modes overwrite target permissions.  
- Admin shares (`C$`, `ADMIN$`, etc.) are excluded from the list.  
- HTA uses Internet Explorer engine — keep the app local; do not load untrusted HTML.

## Troubleshooting

| Issue | What to try |
|-------|-------------|
| *No application is associated…* / `Start-Process` fails | Use `Run-AsAdmin.cmd`, or `mshta.exe` with the `.hta` path |
| Badge stays **Not elevated** | Close other Share Migration windows; run `Run-AsAdmin.cmd` or **Relaunch as Administrator**; accept UAC |
| Few/no permissions shown | Run elevated |
| `Get-SmbShare` errors | Confirm SMB features / Windows edition |
| Import “Target share not found” | Create the share, fix mapping name, Validate |
| Share OK but Path missing | Create the folder, or fix **Target path (NTFS)** |
| NTFS path ≠ share path warning | Intentional override is OK; otherwise clear path and Validate to use the share path |
| NTFS Set-Acl fails | Check path exists, ownership, and elevation |
| Script missing | Keep `scripts\` next to the `.hta` |

## Optional next steps

- Create share/folder if missing (from mapped path)  
- Export share properties (caching, enumeration mode)  
- CSV permission report  
