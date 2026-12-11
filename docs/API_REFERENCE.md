# Worker API reference

This document mirrors the route table in `worker.js`. Update it in the same change as route additions or removals. It is documentation, not a replacement for runtime validation.

Base URL: the deployed Worker origin (for example, `https://ipa-device-server.<account>.workers.dev`).

## Public application API

| Method | Path | Purpose | Access notes |
|---|---|---|---|
| GET | `/health` | Basic health response | No license operation |
| GET | `/v1/ui-config` | Public UI configuration | Public |
| GET | `/v2/theme` | Public theme configuration | Public |
| GET | `/v2/theme/media` | Approved theme media proxy | Restricted asset path/type checks |
| GET | `/v2/status` | Server mode/status | Public |
| POST | `/v2/challenge` | Issue a one-time device challenge | Challenge is short-lived; client signs the bound action |
| POST | `/v2/device/register` | Register a device | License and device proof required |
| POST | `/v2/device/verify` | Verify device/license state | Signed device proof required |
| GET | `/v2/patches?target=3105&channel=stable&buildHash=...` | Return signed active Patch metadata | Compatibility and approved build filtering |
| POST | `/v2/patch/authorize-download` | Authorize one Patch download | One-time challenge; action/device/license/build/Patch binding |
| GET | `/v2/patch/download` | Download authorized Patch bytes | Requires a valid short-lived download ticket |
| POST | `/v2/patch/authorize-apply` | Authorize Patch application | Fresh one-time challenge and current authorization checks |
| GET | `/v2/replacement-files` | List eligible replacement files | Approved build filtering |
| POST | `/v2/replacement/authorize-download` | Authorize replacement download | One-time challenge and approved IPA assignment |
| GET | `/v2/replacement/download` | Download authorized replacement bytes | Requires a valid short-lived download ticket |
| POST | `/v2/replacement/authorize-apply` | Authorize replacement application | Fresh one-time challenge and current authorization checks |

The legacy `/v1/device/register` and `/v1/device/verify` routes return HTTP 410 (`legacy_api_disabled`). Do not build new clients against them.

## Admin API

All `/admin/api/*` routes require the existing Admin session/authentication. Unauthenticated requests return HTTP 401. Mutating requests are subject to the existing audit logging. Admin endpoints are not public app APIs.

| Method | Path | Purpose |
|---|---|---|
| GET | `/admin/api/audit-log` | Read admin audit events |
| GET/PUT | `/admin/api/ui-config` | Read/update UI configuration |
| GET/POST | `/admin/api/theme` | Read/update theme |
| POST | `/admin/api/theme/upload` | Upload approved theme media |
| GET | `/admin/api/theme/history` | Read theme history |
| GET/POST | `/admin/api/server-mode` | Read/change server mode |
| GET | `/admin/api/devices` | List devices |
| POST | `/admin/api/devices/{id}/block` | Block device |
| POST | `/admin/api/devices/{id}/unblock` | Unblock device |
| POST | `/admin/api/devices/{id}/delete` | Delete device |
| POST | `/admin/api/devices/{id}/change-key` | Move device to another valid License |
| GET/POST | `/admin/api/licenses` | List/create Licenses |
| POST | `/admin/api/licenses/reencrypt` | Re-encrypt stored License metadata |
| POST | `/admin/api/licenses/{id}/revoke` or `/activate` | Change License status |
| POST | `/admin/api/licenses/{id}/logout-all` | Remove all devices for a License |
| POST | `/admin/api/licenses/{id}/rename` | Rename License label |
| POST | `/admin/api/licenses/{id}/extend` | Extend a finite License |
| GET | `/admin/api/official-ipa` | List official IPA builds |
| POST | `/admin/api/official-ipa/upload` | Upload/register official IPA |
| POST | `/admin/api/official-ipa/disable` | Disable official IPA |
| POST | `/admin/api/official-ipa/{id}/delete` | Delete official IPA record |
| POST | `/admin/api/official-ipa/{id}/mode` | Change official IPA mode |
| GET | `/admin/api/patches` | List Patch records |
| POST | `/admin/api/patches/upload` | Upload Patch package |
| POST | `/admin/api/patches/{id}/compatibility` | Update iOS/hardware compatibility |
| POST | `/admin/api/patches/{id}/assign` | Assign Patch to an approved IPA |
| POST | `/admin/api/patches/{id}/toggle` | Enable/disable Patch |
| POST | `/admin/api/patches/{id}/delete` | Delete Patch record/release asset |
| GET | `/admin/api/replacement-files` | List replacement file records |
| POST | `/admin/api/replacement-files/upload` | Upload replacement file |
| POST | `/admin/api/replacement-files/{id}/assign` | Assign to an approved IPA |
| POST | `/admin/api/replacement-files/{id}/toggle` | Enable/disable replacement |
| POST | `/admin/api/replacement-files/{id}/delete` | Delete replacement record/asset |

## Shared behavior and security

- Public application routes that issue or consume License/device/Patch/replacement authorization are subject to server mode. Locked or maintenance modes can reject these operations.
- JSON request bodies are bounded by the Worker parser. Do not send secrets in query strings.
- Device challenges are one-time and short-lived. Signatures must bind the requested action and resource to the device, License and build as required by the handler.
- Patch manifests are signed. Clients must verify the signature before trusting metadata.
- Download authorization uses short-lived tickets; the Worker validates the upstream asset hash before serving it.
- Admin credentials, GitHub tokens, signing keys, License keys and device private keys must never be placed in source, docs, logs, reports or CI artifacts.
- Exact request fields and response/error shapes are defined by the handler and its contract tests in `Tests/worker-contract.test.mjs` and `Tests/worker-security.test.mjs`. When changing a contract, update tests and this document together.

## Local validation

```sh
node --check --input-type=module < worker.js
node --test Tests/worker-contract.test.mjs
node --test Tests/worker-security.test.mjs
```
