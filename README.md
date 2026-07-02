# Graph Directory Console

Interactive Microsoft Graph directory administration console for Microsoft Entra ID. The script accepts a Microsoft Graph access token, validates the token shape and audience, then opens guided menus for common directory enumeration and administration tasks.

The tool calls Microsoft Graph directly with `Invoke-WebRequest`. It does not require the Microsoft Graph PowerShell SDK.

## Features

- Supports Microsoft Graph `v1.0` and `beta`.
- Supports Global, USGov, USGovDoD, and China Microsoft Graph clouds.
- Decodes JWT claims locally to show tenant, audience, identity, client ID, expiry, scopes, and roles.
- Adds current-token relationship notes when the token permits the checks.
- Provides readable object output without requiring JSON input during normal guided workflows.
- Supports custom Microsoft Graph requests for `GET`, `POST`, `PATCH`, `PUT`, and `DELETE`.

## Main Menus

- Users: list/search, get, create, update, delete, memberships, transitive memberships, manager, direct reports, license details, license assignment, sign-in session revocation, owned objects, and authentication methods.
- Groups: list/search, get, create, update, delete, members, owners, transitive members, group membership functions, and app role assignments.
- Application registrations: list/search, get, create, update, delete, owners, password credentials, key credentials, federated identity credentials, and verified publisher actions.
- Service principals / enterprise applications: list/search, get, create, update, delete, owners, credentials, app role assignments, OAuth2 permission grants, relationships, key credentials, and token-signing certificates.
- Directory roles and role assignments: active roles, templates, role activation, role members, unified role definitions, custom role definitions, and unified role assignments.
- Administrative units: list/search, get, create, update, delete, members, scoped role members, and scoped unified role assignments.
- Deleted directory items: list, get, restore, and permanently delete deleted users, groups, applications, service principals, and administrative units.
- Custom Microsoft Graph request: run a guided request against any Microsoft Graph path allowed by the token.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+.
- A Microsoft Graph access token for the tenant you are testing.
- Microsoft Graph permissions and Microsoft Entra roles required by the actions you choose.

## Installation

Clone or copy this repository, then run the script from PowerShell:

```powershell
Set-Location .\graph-directory-console
```

No PowerShell modules are required. If your execution policy blocks local scripts, run it with an explicit bypass for the current process:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\GraphDirectoryConsole.ps1 -AccessToken $token
```

On Linux or Kali with PowerShell installed:

```bash
pwsh -NoProfile -File ./GraphDirectoryConsole.ps1 -AccessToken "$token"
```

## Getting a Token

With Azure CLI:

```powershell
az login
$token = az account get-access-token --resource-type ms-graph --query accessToken -o tsv
```

For a specific tenant:

```powershell
az login --tenant <tenant-id>
$token = az account get-access-token --resource-type ms-graph --tenant <tenant-id> --query accessToken -o tsv
```

## Usage

Start the console with default Microsoft Graph `v1.0` and the Global cloud:

```powershell
.\GraphDirectoryConsole.ps1 -AccessToken $token
```

Use the beta API:

```powershell
.\GraphDirectoryConsole.ps1 -AccessToken $token -ApiVersion beta
```

Use a national cloud:

```powershell
.\GraphDirectoryConsole.ps1 -AccessToken $token -Cloud USGov
```

You can also pass a token that already includes the `Bearer` prefix:

```powershell
.\GraphDirectoryConsole.ps1 -AccessToken "Bearer eyJ0eXAiOi..."
```

## Notes

- The access token is not written to disk by this script.
- Output can include sensitive directory data, credentials, or secrets returned by Microsoft Graph. Store terminal logs carefully.
- Delete, credential, role, and assignment actions can affect the tenant. Use only in tenants where you have authorization.

