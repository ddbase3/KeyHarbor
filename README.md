# KeyHarbor

KeyHarbor is the BASE3 implementation plugin for durable API credentials and centrally managed encryption profiles.

The current implementation provides:

- immutable credential records
- owner-bound repository lookups and updates
- service grants stored separately from credential metadata
- migration-owned database schema
- cryptographically secure bearer-token generation
- token parsing and constant-time secret verification
- discovery of credential-protected services through `IClassMap`
- strict duplicate-service detection
- bearer authentication against credential lifecycle and service grants
- user-scoped credential management
- system-administrator credential overview and revocation
- one-time token display during creation and rotation

## Technical service credentials (service-identity extension)

KeyHarbor now supports a separate `CredentialSubject('service', 'contourz')` alongside legacy user-owned credentials. The **owner** remains the administrator who created the key; the **subject** is the principal verified by the credential. They are not interchangeable. Service credentials are HMAC-only and must have explicit, exact operations for each selected service. An unrestricted `authorizeService()` call denies service principals.

Admin creation, editing, rotation, revocation and deletion are available through the existing AJAX-only `KeyHarborAdminDisplay`, guarded on the server with `IAuthorizationService` (`system:admin`). The one-time token is visible only on successful create/rotate. Existing user management excludes service credentials.

Providers must declare the exact methods before administrators can grant them, for example:

```php
new CredentialServiceDefinition('xrm:entity:data', 'XRM Entity Data', '', ['getEntries', 'getEntry']);
```

**No production service is granted automatically.** A newly created service credential cannot authenticate as a human user through `KeyHarborAuthentication`. Step 1 introduces no XRM wiring or browser/data endpoint changes. The subsequent XRM project integration must accept the verified service principal, enforce `ICredentialOperationAccess::authorizeOperation()` and separately invoke the authoritative `IAuthorizationService` plus Memora native ACL. This plugin does **not** create an ACL policy backend or grant administrator rights to services.

### Additive schema migration 002

`KeyHarborMigrationProvider` now declares `Migration002CredentialSubjects`, adding `subject_type`, `subject_id` and per-service `operations_json`. Existing rows are backfilled to `subject_type=user`, `subject_id=owner_user_id`. Migration 001 remains immutable. The project must use the configured `DatabaseMigrationRunner`, not `NoMigrationRunner`. **Database backup and a successful migration check are required before replacing the repository code.** Migration 002 adds columns and does not drop data. See the release INSTALL guide.

## Dependencies

KeyHarbor depends on:

- BASE3 Framework
- CredentialFoundation
- ClientStack (ModularDialog, >= 4.23.0)
- an active `IUsermanager`
- an active `IDatabase` implementation for the default repository
- `DatabaseMigrationRunner` in the final project composition

The plugin does not create tables during normal repository operations. Database
schema is owned by `KeyHarborMigrationProvider` and its immutable migration
steps.

## Dialog UI

The three existing KeyHarbor displays (user credentials, administrator credentials,
and encryption profiles) use `ClientStack`'s `createStandardDialog()` for their
editors and one-time token dialogs. The module is loaded through `IAssetResolver`
and declared as a required dependency in `base3.json`. Dialog body scrolling,
keyboard focus, backdrop, header and action footer are owned by ClientStack,
not by a second KeyHarbor dialog framework. The content remains in the existing
KeyHarbor templates and all actions continue to use the existing AJAX JSON
endpoints. One-time credential tokens are cleared when their dialog closes.

The ClientStack dialog body must remain scrollable on small viewports: when
working with many credential grants or encryption keys, the header and footer
stay visible while the fields scroll independently. The encrypted key material
and all saved encryption profiles are unaffected by this UI-only change.

## Token format

Generated bearer tokens use this format:

```text
b3k_<public-id>_<secret>
```

The components are:

- a 20-character lowercase hexadecimal public id
- a 43-character base64url secret generated from 32 random bytes

Persistence stores only:

- the public id used for indexed lookup
- the SHA-256 hash of the high-entropy random secret

The full token and plaintext secret are returned only by
`GeneratedCredentialToken` during creation or rotation. The management UI shows
the token once. It must not be logged or persisted by callers.

Rotation keeps the internal credential id and ownership metadata, but replaces
the public id and secret hash. The previous token stops authenticating
immediately after the database update.

## User management

`KeyManagementDisplay` is the user-scoped management surface. It resolves the
current actor through `IUsermanager` and supports:

- listing only credentials owned by the current user
- creating bearer credentials
- editing label, notification metadata, expiration and service grants
- rotating the token
- irrevocably revoking a credential

The JSON endpoint never accepts an owner id. Ownership is derived from the
current user and enforced again by `getByOwner()` and `updateForOwner()` in the
repository.

Open the display through the normal BASE3 output route:

```text
name=keymanagementdisplay
out=html
```

The plaintext token is returned only by successful create and rotate actions.
The browser dialog cannot recover a token after it has been closed.

## Administration

`KeyHarborAdminDisplay` requires:

```php
Permission::for('system', 'admin')
```

It provides a searchable ModularGrid overview of all credentials, owners, lifecycle state,
service grants and notification state. Administrators can revoke credentials,
but cannot view or recover secret material. Both administrative tabs share the same
borderless administrative grid, with add/reload/search/reset in the first grid zone, compact lifecycle filtering in the second zone, column menus,
column visibility, reset, row actions and a single loaded-count/action-status footer.
There are no KPI cards or page buttons. The existing JSON POST `mode=list` supports
`page` (default 1), `pageSize` (default 50, maximum 100), `search`, `status`, `sort`
and `direction`. It returns `credentials`, the existing service catalog and `total`
(the filtered count before pagination). InfiniteScrollPlugin requests successive
50-row pages. Search matches stored labels, identifiers, owner metadata and service IDs;
service sorting uses the first stored service ID. The repository filters, counts and
sorts in SQL with a stable credential-ID tie-breaker; only grants for the current page
are hydrated. The existing feature and system administrator checks run on every page
and mutation. The existing creation, editing, rotation, revocation and deletion
operations use ModularDialog; unsuccessful mutations remain in the dialog. No browser
confirmation or browser storage is used in these two tabs. The administration template uses
the same instance-scoped inline initialization as MissionBay ServiceConfigGrid.
The existing TabControl executes it after inserting the AJAX response. Each instance
uses its own root ID and destroys its grid and dialogs and aborts requests when removed.
There is no separately loaded administrator script. Remove the obsolete
`assets/keyharbor/keyharboradmin.js` from deployments of earlier versions.

The administration language files register:

```text
API Credentials
  My Credentials
  All Credentials
```

## Dedicated technical-service credential display

Technical HMAC identities can be administered independently of user API credentials
through the discoverable `keyharborserviceadmindisplay`. This view reuses
`KeyHarborAdminDisplay`'s server-side `IAuthorizationService` check, AJAX modes,
service operation catalog, templates and ClientStack `createStandardDialog()`.
Its list shows only technical (`service`) subjects. The existing
`keyharboradmindisplay` remains an administrator overview of all credentials and
retains its existing service-credential creation button. No new credential storage,
permissions or HTTP API is introduced.

The host's admin page configuration controls tab placement. For XRM, add a
subdisplay named `keyharborserviceadmindisplay` under the existing Credentials
admin tab, preserving all other entries (including optional demo displays).
KeyHarbor owns localized navigation labels in `lang/Administration/`.
If not added as a tab, the discoverable display is still available through the
normal BASE3 output route `name=keyharborserviceadmindisplay&out=html`.

## Service providers

Consumer plugins expose protected services by implementing
`ICredentialServiceProvider` from CredentialFoundation:

```php
final class ExampleCredentialServiceProvider implements ICredentialServiceProvider {

	public static function getName(): string {
		return 'examplecredentialserviceprovider';
	}

	public function getServices(): array {
		return [
			new CredentialServiceDefinition(
				'example:report:read',
				'Example report read',
				'Allows an API credential to read example reports.'
			),
			new CredentialServiceDefinition(
				'example:report:write',
				'Example report write',
				'Allows an API credential to write example reports.'
			)
		];
	}
}
```

`CredentialServiceCatalog` discovers all providers through `IClassMap`. One
provider may expose multiple services. Service ids are sorted for deterministic
output and must be globally unique.

If two providers expose the same service id, KeyHarbor throws
`DuplicateCredentialServiceException`. It does not select a winner and does not
use registration order as a fallback.

Existing credentials may temporarily contain grants for a provider that is no
longer installed. The management UI marks those grants as unavailable. They may
be preserved or removed during editing, but an unavailable service cannot be
newly granted.

## Bearer authentication

Consumer endpoints depend on the CredentialFoundation service:

```php
$result = $credentialService->authenticateBearer(
	$token,
	'example:report:read'
);
```

KeyHarbor validates in this order:

1. token syntax
2. public credential lookup
3. constant-time secret verification
4. revocation state
5. expiration state
6. existence of the requested discovered service
7. grant of that service to the credential

A successful result contains:

- the internal credential id
- the owner user id
- the requested service id
- the credential expiration timestamp, when present

Detailed failure codes are intended for internal handling. Public endpoints
should normally return a generic authentication or authorization response.

A successful service grant does not replace endpoint-specific domain or RBAC
checks.

## HMAC boundary

Bearer-only credentials return `hmac_not_enabled` when passed to
`authenticateHmac()`.

HMAC credentials are authenticated through the dedicated encrypted-secret,
timestamp, nonce and signature verification path. KeyHarbor never treats an
HMAC credential as a bearer credential or falls back to plaintext.

The management UI supports bearer and HMAC credentials. Rotation of HMAC
credentials replaces the hash and encrypted secret together.

## Database schema

Migration `001` creates:

```text
base3_keyharbor_key
base3_keyharbor_grant
```

The key table stores owner metadata, lifecycle state, notification state and
encrypted-secret fields for the HMAC mode. HMAC cannot be enabled without
encrypted secret material.

The grant table stores one row per credential and service id.

No additional migration is required for the management UI. Rotation uses the
existing `public_id` and `secret_hash` columns.

## Ownership boundary

User-scoped consumers must use:

```php
$repository->getByOwner($credentialId, $ownerUserId);
$repository->updateForOwner($credential, $ownerUserId);
```

Both operations include `owner_user_id` in their SQL condition. A
request-provided credential id alone is never sufficient for user-scoped
access.

## Migration activation

`KeyHarborMigrationProvider` is active only when the service bound to
`ICredentialRepository` is the provided `DatabaseCredentialRepository`.
A project that replaces the repository also owns the replacement persistence
schema.

## Expiration notifications

KeyHarbor exposes two classmap-discovered `IMessageTypeDefinition` implementations:

```text
keyharborexpiring
keyharborexpired
```

The providers define text-first default templates with these placeholders:

```text
user_name
key_label
key_public_id
expires_at
service_labels
system_name
manage_url
```

KeyHarbor supplies German and English plain text. The renderer escapes placeholder values inserted into HTML. Administrators remain responsible for safe template markup.

`KeyExpirationNotificationJob` is a policy-controlled job. Its interval policy
allows a successful run at most once per hour. The job:

1. acquires an atomic `IStateStore` lock
2. loads newly expired credentials
3. loads credentials expiring within the next seven days
4. checks the credential results
5. renders each notice and requests personal delivery for a verified owner or direct delivery for a service contact
6. marks the event after queueing or an explicit opt-out. An opt-out creates no queue entries and is counted separately
7. calls `markRun()` after the complete scan
8. releases the lock in `finally`

Individual credential failures are logged and left unmarked so that the next
hourly run retries them. A central loading exception aborts
the run before `markRun()`.

Enable the job in the BASE3 `job` configuration group:

```ini
[job]
keyexpirationnotificationjob.active = 1
keyexpirationnotificationjob.priority = 1
```

MessageHub must provide these active services:

```text
IMessageRenderer
IMessageService
```

The MessageHub queue worker must also be active for queued messages to be
delivered:

```ini
[job]
messagequeueworkerjob.active = 1
messagequeueworkerjob.priority = 1
```

KeyHarbor does not select a transport. MessageHub resolves the template/default
transport according to its own configuration.

Warning and expiry markers use conditional single-column updates:

```text
warning_notified_at
expiry_notified_at
```

After the update, KeyHarbor verifies the stored timestamp with a scalar lookup.
It does not use `IDatabase::affectedRows()`, because adapters such as
Base3IliasDatabase intentionally return `0` even after a successful write.
This keeps the job result aligned with the persisted notification marker and
prevents an already queued notification from being reported as failed.

No new database migration is required because both columns were created by
migration `001`.

## HMAC-SHA256 credentials

Credential creation accepts the immutable authentication mode `bearer` or
`hmac`. HMAC credentials cannot be used through `authenticateBearer()` and
return `hmac_required` instead. Rotation preserves the selected mode and
re-encrypts the newly generated secret.

The HMAC secret is encrypted with sodium secretbox before persistence. The
normal configuration is a direct base64-encoded 32-byte master key:

```ini
[keyharbor]
hmac_master_key = "BASE64_ENCODED_32_BYTE_KEY"
hmac_clock_skew_seconds = 300
```

Generate suitable key material on the CLI with:

```bash
php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'
```

Or generate a complete INI line:

```bash
php -r 'echo "hmac_master_key = \"" . base64_encode(random_bytes(32)) . "\"" . PHP_EOL;'
```

Keep the generated master key stable and protect the configuration file. A
changed or lost master key makes existing encrypted HMAC credential secrets
unreadable. Structured `env` and `file` ConfigValue definitions remain
supported for deployments that explicitly use late value resolution.

The canonical request is the newline-separated sequence:

```text
HTTP_METHOD
/path
raw=query&string
unix_timestamp
nonce
sha256_hex_of_raw_body
```

The raw query string is taken from the URL actually requested by the client,
without the leading `?`, preserving its exact encoding, parameter order and
repeated keys. If the requested URL has no query, this canonical field is
empty. Internal web-server rewrites (for example Apache's `index.php?name=...`
route parameters) must not become part of the signature. In particular, PHP's
`QUERY_STRING` may contain rewritten routing parameters and is not used for
this canonical field.

Request signing and verification use the shared
`Base3\CredentialFoundation\Security\HmacRequestSigner`. KeyHarbor does not
maintain a separate implementation.

The signature is lowercase hexadecimal HMAC-SHA256 over that canonical string,
using the secret part of the one-time token. Consumers transmit the complete
credential token plus `X-BASE3-Timestamp`, `X-BASE3-Nonce` and
`X-BASE3-Signature`. The timestamp must be within the configured clock-skew
window. Nonces are stored atomically in `IStateStore` until the replay window
expires.

`KeyExpirationNotificationJob` remains the only KeyHarbor job. MessageHub and
its queue worker are not modified by this feature.

## Base3IliasLab navigation

Base3IliasLab exposes an `API Keys` area with `My API Keys` and the protected
KeyHarbor administration display.


## AJAX-only management UI

Credential management and administration actions are executed only through JSON AJAX requests.
The KeyHarbor templates contain no HTML forms, submit controls, or action hyperlinks.
Create, update, rotate, revoke, refresh, and administration list operations use explicit buttons and `fetch()`.
The JSON endpoints require a same-origin POST request with `Content-Type: application/json` and
`X-Requested-With: XMLHttpRequest`.

Known HMAC configuration failures are returned with the stable error code `hmac_configuration`.
Unexpected failures receive a short reference id that is also written to the BASE3 logger together
with the original exception class and message.

## Database compatibility

KeyHarbor repository writes do not start, commit, or roll back database transactions. This keeps the repository compatible with host database adapters such as the ILIAS PDO database layer, which may not support transactions through the BASE3 `IDatabase` adapter.

## Permanent deletion

Users may permanently delete only their own revoked credentials. System administrators may permanently delete any revoked credential. Active and expired-but-not-revoked credentials must be revoked first. Deletion is exposed only through the AJAX JSON endpoints. The repository removes grants first, then the revoked credential, and verifies the result with a lookup instead of relying on `IDatabase::affectedRows()`. This is required for adapters such as Base3IliasDatabase, where affected-row counts are intentionally unavailable. KeyHarbor does not use database transactions because the ILIAS database adapter may not support them.

## Accesscontrol authentication

`Base3\KeyHarbor\Accesscontrol\KeyHarborAuthentication` implements BASE3's existing
`IAuthentication` contract and receives `IRequest`, `ICredentialAccess` and
`IUsermanager` through project composition. The authentication does not grant
an API service; each endpoint must authorize its own declared service.

Personal credentials store the **native host user primary key** (`User::$id`).
The host's authentication identifier may be the current exact **login name**
(`User::$userid`), a different field from the native account ID.
`KeyHarborAuthentication` therefore verifies the credential and resolves the
native user through `IUsermanager::getUserById()` before returning the current
login identifier to `SelectedAccesscontrol`. The native ID must exactly match
the returned user. A deleted or unresolved user, or an empty login, is denied.
A login containing only digits is still a login, never implicitly a database ID.
No stored historical owner-login snapshot is used for authentication.

A missing credential remains inactive. An invalid explicit credential returns
`0` so it cannot fall back to a browser session. Verified HMAC service
credentials never become human sessions. The existing technical HMAC service
operations and their grants are unchanged.

The XRM project composition registers the authentication last:

```php
fn() => new KeyHarborAuthentication(
    $c->get(IRequest::class),
    $c->get(ICredentialAccess::class),
    $c->get(IUsermanager::class)
)
```

## HTTP usage information

When a service provider declares `CredentialHttpEndpointDefinition` entries,
KeyHarbor's personal credential editor displays the HTTP method, absolute URL,
authentication headers, and optional example JSON request from the **owning
provider's** metadata. These are instructions, not automatically granted routes.
The current site origin supplies the hostname. The token itself is shown
only once on issue or rotation; usage examples contain placeholders, not secrets.
Credentials must still receive the explicit service grant and pass the normal
application authorization at request time.

## Documentation

- [Frequently Asked Questions](docs/faq.md)
- [Privacy and data processing](PRIVACY.md)


## Managed encryption profiles

Encryption is administered in **one separate** `EncryptionProfilesDisplay` page.
The existing `KeyManagementDisplay` and `KeyHarborAdminDisplay` retain their
API credential responsibilities and user interfaces. In the supplied BASE3/ILIAS
Lab project configuration the new page appears as a single additional subtab
under Credentials. No new navigation subsystem is used.

`EncryptionProfileService` implements `Base3\CredentialFoundation\Api\IEncryptionProfileService`
from CredentialFoundation and is registered in the KeyHarbor plugin through DI.
Profile changes require the existing `system/admin` and encryption feature authorization
and AJAX JSON POST. The profile list uses the standard ClientStack ModularGrid,
including server-mode InfiniteScrollPlugin (50 rows), and ModularDialog for editors
and confirmations. It follows the accepted KeyHarbor administration tabs and the
MissionBay Provider LLM reference. The template initializes its own AJAX instance,
not a global script. The existing SettingsStore inventory is filtered and sorted
before paging; no additional store or query path is introduced.

The authoritative profile definitions remain in `keyharbor_encryption_profiles`:
name = stable profile ID, value = label, ICrypt method, active `key_id`, and the map
of source definitions under `keys`. Consumers choose a profile ID in their own
configuration via `IEncryptionProfileService::getProfileIds()` and resolve it
through `getWriteKey()`. KeyHarbor no longer administers consumer assignments.

A source definition supports exactly `fixed`, `configuration`, `env` or `file`.
Environment and file sources resolve using BASE3 `IConfigValueResolver` at
runtime; `configuration` uses the existing group/key resolver. Fixed sources
are encrypted **before** entering `ISettingsStore` with the existing
`CredentialSecretCipher` and its deployment master key. Fixed secrets therefore
require `keyharbor.hmac_master_key` to be configured as a base64-encoded 32-byte
value or a supported env/file resolver definition. The UI never returns fixed
secrets or their encrypted ciphertext/nonce. New profiles can be saved without
manually adding keys: KeyHarbor generates the first `fixed` key and its random
ID on the server. For newly added `fixed` entries, the administrator may leave
the key ID empty, and KeyHarbor generates it as well. The administrator never
enters or receives plaintext fixed-key material. Adding keys from `env`, `file`
or `configuration` still requires the appropriate source settings.
Back up the KeyHarbor master key separately from settings storage.

If a fixed-key save reports that the KeyHarbor master key is unavailable,
configure `keyharbor.hmac_master_key` in the active BASE3 `IConfiguration`
backend. This is a deployment-level prerequisite, not the key entered in the
profile form. Generate a master key using
`php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'` and configure the
resulting base64 value, or configure an `env`/`file` ConfigValue definition.
In embedded deployments, use the actual active BASE3 configuration backend
rather than assuming a project-local INI file. Do not replace an existing
master key: previous fixed secrets and HMAC credentials may become unreadable.
The encryption administration returns a localized, actionable message for
this configuration error instead of a generic error reference; unexpected
failures continue to be logged with their reference ID.

Encryption method IDs are discovered from BASE3 `ICrypt`; KeyHarbor does not
implement encryption algorithms. A profile's method and ID are immutable after
creation. Global uniqueness of key IDs is checked across configured profiles.
Stored encryption profile records and their key definitions are intentionally
**not deletable** through KeyHarbor administration or its AJAX API. A persisted
key ID, source mode, source path/name and fixed secret cannot be edited or
replaced. The UI renders stored keys read-only and offers **Cancel** only
for new entries not yet saved. The server rejects omitted or changed stored
keys even when a direct JSON request bypasses the editor. Labels, additional
keys and the active key selection can still be updated.

For profiles whose active key uses `fixed`, the **Rotate** action reuses the
same server-side generation as initial creation: it generates 32 random bytes,
base64-encodes them, encrypts the result with the existing master key and
saves it under a new globally unique key ID. Only the active
key ID changes. All previous keys remain available to `getReadKey()` so
historical ciphertext remains readable. Unlike API credential rotation,
**encryption-key rotation does not revoke or overwrite old secrets**.

For `env`, `file` and `configuration` key sources, operators add a new
uniquely named source, then select it as active. KeyHarbor does not modify
external secret files, environment variables or configuration values. These
sources remain mutable outside KeyHarbor; external changes can still break
historical decryption. Changing a consumer profile selection does not prove that a
historical key is unused. KeyHarbor never scans consumers' data tables.

Consumers persist method and key ID beside ciphertext. The selected profile determines only new writes; `getReadKey($method, $keyId)` finds
previously configured keys independently of the current profile selection.
Deleting key material outside KeyHarbor or changing external secret material
may permanently make historical data unreadable. KeyHarbor cannot determine
whether a key is still needed by arbitrary external data. Persisted profiles
and keys are protected from deletion through the application, but the SettingsStore
backend and the KeyHarbor master key still require reliable backups and
access control according to deployment-specific retention policies.

MissionBay database-memory component presets expose an optional `encryptionprofile`
field through the existing schema-driven component preset editor. The empty
selection explicitly disables encryption for new writes. MissionBay conversation
migration 002 transfers existing `keyharbor_encryption_targets` assignments into
those presets and removes the obsolete records only after verification. Existing
ciphertext, profiles and historical keys are not rewritten. See MissionBay's
conversation-storage migration documentation for upgrade and restoration steps.

## Embedded administration page headings

All four KeyHarbor views render one localized `<h3>` and a lead paragraph above
ModularGrid; action controls are grid toolbar contributions. The heading,
description, layout, spacing, menus, cells and dialog presentation follow the
MissionBay Provider LLM `ServiceConfigGrid.php` reference. The BASE3 tab owns
navigation and page structure. No extra ARIA landmarks are introduced. The
personal, administrator and service-administrator workflows are unchanged.

The `KeyHarborAdministrationDisplayTest` and `AjaxOnlyUiTest` cover the templates in all 12 locales, normal and error states, and the shared grid/dialog wiring. `DatabaseCredentialQueryBoundariesTest` and `KeyHarborDisplayEndpointsTest` cover SQL query boundaries, pagination, list scope and authorization.

`test/Display/KeyHarborAdministrationGridBrowserTest.py` compares all three credential views and encryption profiles with the MissionBay LLM template using the actual ClientStack and host styles. It runs ten independent scenarios (all four tabs in each), including both deployed/development grid assets, different CSS load orders, German/English, desktop/mobile, empty and short lists. It uses isolated simulated AJAX responses and clipboard writes, so it is not a live database or native authorization integration test. Run with PHP CLI, Chromium and Python Playwright installed, from an XRM checkout containing MissionBay, ClientStack and Base3Template:

```sh
python plugin/KeyHarbor/test/Display/KeyHarborAdministrationGridBrowserTest.py
```

The AJAX lifecycle regression test uses the actual ClientStack TabControl template:

```sh
python plugin/KeyHarbor/test/Display/KeyHarborAdministrationTabBrowserTest.py
```

Set `CHROMIUM_EXECUTABLE` and `KEYHARBOR_BROWSER_OUTPUT` if needed. Results and screenshots are written outside the application tree by default.

The encryption migration integration smoke and existing component preset editor tests use the XRM checkout, PHP CLI, Sodium and the same browser dependencies:

```sh
php plugin/KeyHarbor/test/Integration/MemoryEncryptionProfileMigrationSmoke.php
python plugin/KeyHarbor/test/Integration/MemoryEncryptionProfilePresetBrowserTest.py
```

The smoke uses a temporary real JsonSettingsStore and SodiumCrypt with existing conversation database and authorization fixtures. The browser test obtains the profile enum from the real resource and opens the existing component preset editor; only AJAX responses are simulated. Neither test replaces live MySQL or host-authorization verification.

## Resource constraint grant draft (phase 1 integration pending)

The existing credential grant table is extended by migration 003 with nullable
`constraints_json`. The value is a map from granted operation name to versioned
resource expression, scoped by the grant's existing `service_id`. The admin JSON
endpoint accepts `resource_constraints` keyed by service and operation and validates
expressions against the service provider's declared resource attributes. The admin
editor currently provides an explicit JSON input for these conditions.

This implementation stores declarations only. It does not execute or implicitly
authorize any resource query. Consumers requiring a resource grant must reject
missing constraints and must validate and compile the expression against their
own query owner. No entity access is implied by the operation grant alone.

The migration adds a nullable column without modifying existing operation grants.
Older credentials have no resource constraints. This is an in-progress source
snapshot, not a production-ready authorization change. Full XRM enforcement,
translations beyond English/German, persistent integration tests, and runtime
release testing are pending.

## Discoverable Settings entries

KeyHarbor owns the Credentials root tab and its My Credentials, KeyHarbor
Administration, Service Administration, and Encryption Profiles children.
`src/SettingsTab/` supplies their feature declarations and
`KeyHarbor/lang/Settings/` owns every label and description. The personal
credentials entry defaults to the existing `base3authenticatedcriterion`
audience; other administrative entries default to `administration`. Direct
HTML/JSON endpoints check their feature before executing operations. The
credential service's existing owner and subject checks remain in force.
External demo tabs belong to the demo's own provider plugin.

## HTTP service publication and cross-origin browser integration

The detailed contract and operational reference is available in
[HTTP service and CORS documentation](docs/http-services-and-browser-cors.md).
The current XRM project handles CORS at the host HTTP transport boundary,
using the existing KeyHarbor service catalog. The plugin itself introduces
no alternate CORS service, authorization engine or credential state store.

## Historical migration readiness

The existing migration classes in this plugin now implement the independent `ILegacyDatabaseMigration` marker and declare `down(): void` that throws `MigrationException('Not implemented')`. This is not a working reverse migration. Existing `up()` behavior, migration identities, versions, and providers are unchanged. The BASE3 runner skips only the stored checksum comparison for already-applied marked migrations; unapplied migrations still run forward and are recorded in `base3_migrations`. No database data or historical records are modified by this source update. The marker may be removed after the stored checksum has been deliberately reconciled with the final unmarked source file.

## Personal credential ModularGrid migration

`KeyManagementDisplay` uses the same standard zones, control styles, 50-record server-side infinite scrolling and instance-scoped ModularDialog lifecycle as the accepted administration views. It retains the existing AJAX JSON POST `list`, `create`, `update`, `rotate`, `revoke` and `delete` operations. List accepts `page`, `pageSize`, `search`, `status`, `sort` and `direction` and returns `credentials`, `total`, `services` and `profile`. The native owner is always obtained from the authenticated user; client-supplied owner or service scope cannot alter it. `DatabaseCredentialRepository` shares its single count/page query implementation between owner and administrator listing, with the owner and user-subject predicates applied before count and pagination. No schema change is required.

Personal edit/create retains immutable authentication mode for existing credentials, expiry and notification validation, service grants (including removal of unavailable grants), HTTP examples for bearer and signed requests, and one-time token presentation/copy. Cancel, pending/failure, and revoked/expired action restrictions remain. The personal tab initializes from its unique PHP-rendered fragment on every AJAX load and destroys its grid, dialogs and pending requests on removal. Remove the obsolete `keymanagement.js` using `sh plugin/KeyHarbor/REMOVE-LEGACY-KEYMANAGEMENT-JS.sh` from the XRM root after extraction. The script is idempotent and refuses to delete an unknown modified file. Encryption profiles and the accepted administration workflows are not replaced.

## Administration grid conventions

The manual list Reload caption uses the common localized BASE3 vocabulary. Credential management, rotation, revocation and encryption-profile operations are unchanged.

Personal expiry notices call IMessageService::notify with the native account ID only. A changed login has no impact on notification ownership. The message service resolves the account's current selected destinations; a stored email address is not used for personal delivery. Service credentials continue to use a direct address. Configure the personal channels on both expiry types before enabling the job. A recorded marker includes intentional opt-out and does not prove external delivery.

## Native account deletion

The host account deletion operation injects `ICredentialRepository` and invokes `erasePersonalForOwner($nativeUserId)` to delete all personal credentials and their grants, including still-active keys. This is a trusted storage operation of the already authorized host deletion flow, not an unrestricted public action. No service credentials are deleted because their subjects are independent of human accounts. The host must separately review service contact and issuer metadata. Prevent new account work and drain jobs first; do not reuse the ID until erasure succeeds. The operation has its own transaction and is idempotent.

When MessageHub is installed, also invoke its account erasure contract; see [account identity and deletion](../MessagingFoundation/docs/MessageHub-Integration.md#account-identity-and-deletion). The account deletion operation belongs to the native host, not KeyHarbor.

The database integration test `test/Integration/PersonalCredentialErasureDatabaseTest.php` requires an empty, disposable `BASE3_KEYHARBOR_TEST_DB` named with the prefix `base3_test_`. The connection variables are `BASE3_TEST_DB_HOST`, `BASE3_TEST_DB_USER` and `BASE3_TEST_DB_PASSWORD`. It verifies transaction rollback, scoped deletion and retention of independent service subjects.

## PrivacyDesk owner participation

See [PRIVACY.md](PRIVACY.md#privacydesk-owner-participation) for the request scopes, export projection, and actual retention and processing boundaries. No new required deployment configuration.

### Verification

The owner participant and repository tests live in this module’s `test/` directory. Run PHP lint and the module PHPUnit suite on the supported PHP version; run the existing identity/erasure integration fixture against a dedicated, empty `base3_test_*` MySQL/MariaDB database. Do not run that fixture against production. The supplied archive was checked for ZIP integrity, exact differential scope, repeat extraction, PHP lexical structure and all twelve translation catalogs. PHP and PHPUnit were unavailable in the build environment; execution and concurrent host verification are not certified.
