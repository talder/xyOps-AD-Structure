<p align="center"><img src="https://raw.githubusercontent.com/talder/xyOps-AD-Structure/refs/heads/main/logo.png" height="108" alt="xyOps AD Structure Logo"/></p>
<h1 align="center">xyOps AD Structure</h1>

# xyOps Active Directory Structure Event Plugin

[![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)](https://github.com/xyOps/xyOps-AD-Structure)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE.md)
[![PowerShell](https://img.shields.io/badge/PowerShell-7.0+-blue.svg)](https://github.com/PowerShell/PowerShell)
[![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)]()

A comprehensive **toolset** for Active Directory OU and structure management. Includes **9 dedicated tools** across 3 categories — OU lifecycle, OU information, and OU management. Destructive tools default to **dry-run mode** for safety. This is an **event plugin** — use it as a step in an xyOps workflow.

## Disclaimer

**USE AT YOUR OWN RISK.** This software is provided "as is", without warranty of any kind, express or implied. The author and contributors are not responsible for any damages, data loss, or other issues that may arise from the use of this software. Always test in non-production environments first.

---

## Tools (9)

### OU Lifecycle (4)
| Tool | Description |
|------|-------------|
| **Create OU** | Create a new Organizational Unit with optional protection and managed-by |
| **Delete OU** | Delete an OU after explicitly removing protection (dry-run by default) |
| **Rename OU** | Rename an Organizational Unit (dry-run by default) |
| **Move OU** | Move an OU to a different parent container (dry-run by default) |

### OU Information (1)
| Tool | Description |
|------|-------------|
| **List OU Tree** | Display the OU hierarchy as an indented tree with optional object counts |

### OU Management (4)
| Tool | Description |
|------|-------------|
| **Set OU Protection** | Enable or disable accidental deletion protection on OU(s) |
| **Set OU Description** | Update description and managed-by on an OU |
| **Delegate OU** | Delegate common permissions (FullControl, CreateDeleteUsers, etc.) to a user or group (dry-run by default) |
| **Manage GPO Links** | Link or unlink Group Policy Objects to/from an OU (dry-run by default) |

## Features

### Safety — Dry-Run Mode
All destructive tools default to **dry-run mode** (`dryRun = true`). The Delete OU tool additionally requires explicit `removeProtection = true` and `recursive = true` for non-empty OUs.

Dry-run enabled by default on: Delete OU, Rename OU, Move OU, Delegate OU, Manage GPO Links.

### OU Tree Visualization
The List OU Tree tool renders OUs as an indented tree with `|--` connectors. Configurable max depth and optional per-OU object counts. Capped at 200 OUs for performance.

### Delegation Presets
The Delegate OU tool supports 6 common permission sets:
- **FullControl** — Full control on OU and all child objects
- **CreateDeleteUsers** — Create and delete user objects
- **CreateDeleteGroups** — Create and delete group objects
- **CreateDeleteComputers** — Create and delete computer objects
- **ResetPasswords** — Reset passwords on user objects
- **ReadAll** — Read-only access to OU and all child objects

### GPO Link Management
Link or unlink GPOs with optional enforcement and link order control. Requires the GroupPolicy PowerShell module.

### Audit Trail
Every action emits structured results including the tool name, success/failure status, and counts.

## Prerequisites

> **Important:** The machine running this plugin must meet the following requirements.

### 1. ActiveDirectory PowerShell Module (RSAT)

**Windows 10/11:**
```powershell
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
```

**Windows Server:**
```powershell
Install-WindowsFeature RSAT-AD-PowerShell
```

### 2. GroupPolicy Module (for GPO link management)

**Windows 10/11:**
```powershell
Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0
```

**Windows Server:**
```powershell
Install-WindowsFeature GPMC
```

### 3. Domain Connectivity

The machine must be **domain-joined** or have network connectivity to a domain controller.

### 4. Account Permissions

| Scenario | Required Permission |
|----------|-------------------|
| Create/delete OUs | Domain Admins or delegated OU permissions |
| Rename/move OUs | Write permission on OU objects |
| Modify OU protection | Domain Admins or delegated permissions |
| Delegate permissions | Domain Admins or account with Modify Permissions |
| Manage GPO links | Domain Admins or Delegated GPO link permissions |

## Installation

1. Clone or download this repository to your xyOps plugins directory
2. The plugin will verify that the ActiveDirectory module is installed on first run
3. GPO link management requires the GroupPolicy module (checked at runtime)

## Configuration

The plugin uses a **toolset** architecture — select a tool from the dropdown, and only the relevant parameters for that tool are shown.

### Common Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `targetOU` | Text | — | Target OU distinguished name |
| `dryRun` | Checkbox | `true` | Preview changes without executing (destructive tools only) |

### Tool-Specific Parameters

| Parameter | Tool(s) | Type | Description |
|-----------|---------|------|-------------|
| `ouName` | Create OU | Text | Name of the new OU |
| `parentOU` | Create OU | Text | Parent container DN |
| `protectFromDeletion` | Create OU, Set Protection | Checkbox | Enable deletion protection |
| `removeProtection` | Delete OU | Checkbox | Remove protection before deleting |
| `recursive` | Delete OU | Checkbox | Delete all child objects |
| `newName` | Rename OU | Text | New name for the OU |
| `newParentOU` | Move OU | Text | New parent container DN |
| `searchBase` | List OU Tree | Text | Root DN for tree display |
| `maxDepth` | List OU Tree | Number | Maximum tree depth (default: 10) |
| `showObjectCounts` | List OU Tree | Checkbox | Count child objects per OU |
| `trustee` | Delegate OU | Text | User/group to delegate to |
| `permission` | Delegate OU | Select | Permission set to delegate |
| `gpoName` | Manage GPO Links | Text | GPO display name |
| `linkAction` | Manage GPO Links | Select | Link or Unlink |
| `enforced` | Manage GPO Links | Checkbox | Enforce GPO link |

---

## Version History

| Version | Date | Description |
|---------|------|-------------|
| 1.0.0 | 2026-02-22 | Initial release with 9 tools |

---

For changelog details, see [CHANGELOG.md](CHANGELOG.md).
