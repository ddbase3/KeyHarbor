# KeyHarbor Privacy and Data Processing

This document describes the data processed by the KeyHarbor plugin itself. It covers credential management, credential authentication, persistent credential metadata, HMAC replay protection, administration, logging, and expiration notifications.

This document is technical documentation and is not a legal privacy notice. The final deployment must also document the concrete database, state-store, logger, messaging, backup, access-control, and hosting implementations that surround KeyHarbor.

## Purpose and scope

KeyHarbor provides durable API credentials for BASE3 services. A credential is issued by a user and authenticates either that user or an explicitly named technical service. It grants one or more logical services and can optionally expire. The plugin supports bearer tokens and HMAC-SHA256 credentials.

The component processes security-sensitive authentication material and can also process personal data because credentials are associated with user accounts and notification recipients.

## Persistent credential data

The default database repository stores credential records in `base3_keyharbor_key` and grants in `base3_keyharbor_grant`.

A credential record contains:

- internal credential id
- public credential id
- owner (issuing administrator) user id
- authenticated subject type (`user` or `service`)
- authenticated subject identifier (stable user or service id)
- owner login
- owner display name
- notification address
- notification language
- user-defined credential label
- SHA-256 secret hash
- HMAC-enabled flag
- encrypted HMAC secret, if HMAC mode is enabled
- encryption nonce, if HMAC mode is enabled
- creation timestamp
- expiration timestamp, if configured
- revocation timestamp, if revoked
- warning notification timestamp, if sent
- expiry notification timestamp, if sent

The grant table stores:

- credential id
- granted service id
- creation timestamp
- optional JSON list of specifically granted service operations (exact method names)
- optional versioned resource-constraint JSON per granted operation in `constraints_json`; this can contain resource attributes and values configured by the administrator

Owner identifiers, login names, display names, notification addresses, and user-defined labels can be personal data.

## Plaintext credential tokens

A generated token contains a public id and a high-entropy secret.

KeyHarbor does not persist the full plaintext token. The full token is available only in memory during creation or rotation and is returned to the user-facing JSON endpoint once.

The management browser UI displays the token in a dialog. The provided JavaScript does not store it in local storage, session storage, or cookies. When the dialog is closed, the token text is cleared from the dialog.

The UI offers a copy action. If the user copies the token, the token enters the browser and operating-system clipboard environment. Clipboard history, synchronization, or retention is outside KeyHarbor's control.

## Bearer secret storage

For bearer credentials, the database stores only the SHA-256 hash of the random 32-byte secret. The plaintext secret is not recoverable from the stored credential record through KeyHarbor.

Authentication hashes the presented secret and compares it with the stored hash using a constant-time comparison.

Because the generated secret is high-entropy random material, this hash is used as a token verifier rather than as a human-password hash.

## HMAC secret storage

HMAC validation requires the original secret, so an HMAC-enabled credential stores an encrypted copy of the secret.

KeyHarbor uses sodium `secretbox` with:

- a configured 32-byte master key
- a random 24-byte nonce per encryption
- base64-encoded ciphertext and nonce in the database

The master key itself is not stored in the credential table. It is obtained from BASE3 configuration directly or through an `env` or `file` ConfigValue definition.

The master key is highly sensitive deployment configuration. It must be access-controlled, backed up appropriately, and kept stable for as long as existing HMAC credentials must remain usable.

## HMAC request data

For an HMAC-authenticated request, KeyHarbor processes:

- full credential token from the Authorization header
- request method
- request path
- original raw query string from the client-requested URL (not internal server rewrite parameters)
- Unix timestamp header
- nonce header
- HMAC signature header
- raw request body

The raw body is read so KeyHarbor can calculate its SHA-256 digest for canonical request verification. Signing and verification use the stateless `Base3\CredentialFoundation\Security\HmacRequestSigner` without additional storage, logging or recipients.

These values are held for request processing. The authentication code does not persist the full token, signature, raw nonce, query string, or body to the credential database.

The surrounding HTTP server, reverse proxy, application host, or diagnostics system may have its own request logging. That behavior is outside KeyHarbor and must be reviewed separately.

## HMAC replay state

After a valid HMAC signature is verified, KeyHarbor writes temporary replay state through `IStateStore`.

The replay-state key contains:

- credential id
- SHA-256 hash of the nonce

The state value is the request timestamp. The entry receives a TTL of twice the configured clock-skew window plus 60 seconds.

The raw nonce is not stored in the replay-state key. The state exists only to detect reuse within the accepted replay window.

The concrete state-store backend determines the physical storage location.

## Current request identity

The credential service can retain the currently identified credential and identity in its service instance between identity establishment and the subsequent service authorization call.

This state is runtime request context, not durable credential persistence. The surrounding runtime must ensure that request-scoped authentication state is reset correctly before processing a new explicit credential request. `KeyHarborAuthentication` calls `reset()` when it begins a credential login attempt.

## User management data

The user management service reads the current user from `IUsermanager` and may use:

- user id
- login
- display name
- email address
- language
- system administrator permission

For credential creation, owner id, login, and display name are copied into the credential record. The language defaults to the account language. Personal credentials store no notification address on creation or edit. Existing historical addresses may remain in storage and backups until the next edit or deletion. They are never used for personal delivery. A service credential can use the administrator email as the initial contact.

The user-facing list response also returns the current user's id, login, name, email, language, and admin flag to that user's browser.

## Ownership protection

User-scoped credential management derives the owner from the current user and excludes service subjects. The client does not submit an owner id when creating or editing credentials.

Repository methods for user-scoped reads and updates include `owner_user_id` in their database condition. A credential id by itself is not sufficient for user-scoped access.

## Administration data

The dedicated `keyharborserviceadmindisplay` reuses the existing authenticated
administrator API and authorization. It lists technical service credentials only,
without introducing a separate dataset or additional disclosure recipients.
The general administrator overview remains available.

The administration display requires system administrator permission. Its JSON list can expose all stored credential metadata needed for administration, including:

- credential id and public id
- owner (issuing administrator) user id
- authenticated subject type (`user` or `service`)
- authenticated subject identifier (stable user or service id)
- owner login
- owner display name
- service contact address, if applicable, and notification language
- label
- authentication mode
- creation, expiration, revocation, and notification timestamps
- status
- granted service ids
- subject type, subject id and per-service operation grants

It does not expose the secret hash, encrypted HMAC secret, encryption nonce, or full plaintext token.

Access to the administration display should therefore be treated as access to account-related security metadata and personal data.

## Credential labels

Credential labels are user-controlled strings. Operators and users should not put unnecessary personal, confidential, or secret information into labels because labels are persisted, shown in administration, and can be included in expiration notifications.

## Service grants

Service ids are technical authorization metadata. They reveal which protected capabilities were granted to a credential.

In some deployments this may itself be sensitive operational information and should be covered by normal access controls and backup protections.

## Expiration notifications

If `KeyExpirationNotificationJob` is enabled, KeyHarbor scans for newly expired credentials and credentials expiring within the next seven days.

The rendered notification context contains:

- owner display name
- credential label
- credential public id
- expiration time
- granted service labels
- system name
- management URL

Personal notices use the verified owner account and its current channel choices. Only service credentials use a direct contact.

Message metadata additionally contains:

- internal credential id
- public id
- owner (issuing administrator) user id
- authenticated subject type (`user` or `service`)
- authenticated subject identifier (stable user or service id)
- notification kind (`expiring` or `expired`)

KeyHarbor enqueues the message through MessagingFoundation interfaces. The active messaging implementation determines queue persistence, transport selection, provider communication, delivery logs, retention, and any external transfer.

KeyHarbor itself does not choose the final transport.

## Notification markers

After queueing or an explicit personal opt-out, KeyHarbor writes either:

- `warning_notified_at`
- `expiry_notified_at`

This prevents the normal job path from repeatedly queueing the same notification. If queueing fails, the marker remains unset so a later run can retry.

Changing a credential expiration resets both notification markers so the new expiration lifecycle can be notified again.

## Logging

KeyHarbor uses the BASE3 logger for unexpected management errors and notification failures.

Management display error logs can include:

- KeyHarbor scope
- generated error reference id
- exception class
- exception message
- source file and line
- chained exception details

The expiration job warning log can include:

- credential id
- notification kind
- error message
- exception class

The authentication service does not intentionally log:

- presented credential token
- bearer secret
- HMAC secret
- HMAC signature
- HMAC nonce
- raw request body

Operators should still review the configured logger, PHP error handling, web-server access logs, reverse-proxy logs, and exception reporting because those systems exist outside this plugin.

## Management request bodies

The management and administration JSON endpoints accept same-origin application requests through JSON AJAX POST calls. User management request bodies can contain:

- credential id
- label
- notification address
- notification language
- expiration timestamp
- service ids
- requested authentication mode during creation

These request bodies are not explicitly logged by KeyHarbor.

## Credential authentication results

Successful authentication results can contain:

- credential id
- owner (issuing administrator) user id
- authenticated subject type (`user` or `service`)
- authenticated subject identifier (stable user or service id)
- service id
- expiration timestamp

Failed results contain detailed internal failure codes. Consumers decide how much of that information to expose to their API clients.

Detailed public failure responses can reveal credential lifecycle state, so consumer endpoints should make an intentional choice about their error mapping.

## Access-control identity

`KeyHarborAuthentication` verifies the explicit credential's native user ID and performs a fresh native `IUsermanager::getUserById()` lookup to obtain the host authentication login (`User::$userid`). The stored owner-login snapshot is not trusted for authentication. This adds an existing account-directory read during personal token authentication but no second identity store or credential disclosure. The native ID and login remain distinct; deleted or unresolved accounts are denied.

If an explicit credential is malformed or fails authentication, the authentication returns user id `0`. This prevents a failed API credential from being silently replaced by an unrelated host-session identity when KeyHarbor authentication is active for the request.

If no credential headers are present, the KeyHarbor authentication remains inactive.

## Retention

KeyHarbor has no automatic credential-retention purge.

Credential lifecycle behavior is:

1. Active credentials remain stored.
2. Expired credentials remain stored.
3. Revocation adds a revocation timestamp but keeps the record.
4. Permanent deletion is allowed only after revocation.
5. Explicit deletion removes grants and then the credential record.

A deployment must therefore define its own operational retention policy for revoked and expired credentials and decide when authorized deletion should occur.

## Deletion

Users can permanently delete only their own revoked credentials. System administrators can permanently delete any revoked credential.

Deletion removes service-grant rows first and then the credential row. The repository verifies deletion by performing a lookup after the delete operation.

Deleting a credential from KeyHarbor does not automatically delete records that may already have been copied into other systems, for example message queues, delivery logs, backups, infrastructure logs, or audit systems. Those systems require their own retention and deletion rules.

## Database backups

Database backups can contain:

- owner identity data
- notification addresses
- credential labels
- service grants
- secret hashes
- encrypted HMAC secret material
- lifecycle timestamps

Backups should therefore receive access controls and retention appropriate for authentication data and personal data.

For HMAC credentials, database backups and the HMAC master key together can restore decryptable HMAC secret material. Master-key backup and separation should be designed deliberately.

## External communication

KeyHarbor's core credential storage and authentication paths do not contact an external HTTP service.

External communication can occur when expiration messages are delivered by the configured messaging system. The actual transport and provider are outside KeyHarbor and must be documented by that implementation and deployment.

## Browser-side processing

The provided management JavaScript performs local UI behavior and same-origin JSON requests. It does not contain third-party analytics or remote asset calls.

The one-time token can be copied through the browser clipboard API when the user requests it.

## Data minimization recommendations

For a production deployment:

- use technical labels that do not contain unnecessary personal data
- grant only required service ids
- configure expiration only when it is operationally useful
- use a notification address appropriate for the credential owner or responsible team
- avoid exposing detailed credential failure reasons to untrusted callers unless required
- do not log full Authorization headers
- do not log raw HMAC request bodies by default
- protect the HMAC master key separately from normal credential administration
- periodically delete revoked credentials according to the deployment's retention policy

## Operator checklist

Before production use, document and verify:

- database backend and backup policy
- state-store backend used for replay protection and worker locks
- HMAC master-key storage, backup, access, and rotation procedure
- accepted HMAC clock-skew configuration
- user and administrator permission mapping
- credential retention and deletion schedule
- logger backend and log retention
- web-server and reverse-proxy treatment of Authorization headers and request bodies
- messaging implementation, queue persistence, transport, and provider
- notification retention and delivery logs
- handling of clipboard and browser security in administrator and user environments

## Authorization update (2026-10-19)

Credential management's administrator decision is delegated to the single
`IAuthorizationService` selected by project composition. KeyHarbor no longer reads
permissions through `IUsermanager::can()`. Existing credential persistence, logging,
expiry and deletion behavior is otherwise unaffected by this authorization refactor.


## Managed encryption profiles and access

KeyHarbor stores administrator-configured encryption profiles in the
`ISettingsStore` group `keyharbor_encryption_profiles`. Profile data consists of
administrator-chosen IDs and labels, encryption method, active key ID and source
definitions. Labels and file/environment/configuration source names can contain
organization-sensitive information. These details remain protected by the existing
system administration and encryption feature permissions. Only stable profile IDs
are exposed to authorized component preset configuration through the existing schema.
The selected ID is stored by the consumer; the obsolete KeyHarbor assignment group
is removed after verified transfer by MissionBay conversation migration 002.
Component preset permissions now govern selection; profile administration permissions
are unchanged. Selecting no profile disables encryption for new writes only.
The profile grid returns bounded pages of safe metadata, does not persist browser
preferences or secrets, and destroys the dialog state on AJAX panel removal.

A `fixed` secret is encrypted with the existing KeyHarbor HMAC master key using
sodium secretbox and a random nonce before it is passed to `ISettingsStore`.
The encrypted ciphertext and nonce, but not the raw value, are stored in the
profile. For newly created fixed keys, the secret is generated only on the
server from secure random bytes. The plaintext is not submitted by or returned
to the browser. A newly created profile with no keys automatically receives
one fixed key with a generated unique ID. The encryption key is resolved on
demand for trusted runtime consumers. The selected source may alternatively refer to `env`, `file`, or
BASE3 configuration; in those cases KeyHarbor stores the source definition,
not the resolved secret. Access to those sources and master-key backups depends
on the actual deployment. Source definitions are never sent with fixed secrets
in JSON administration responses.

Persisted encryption profiles and keys cannot be deleted or altered through
the KeyHarbor administration API. Key rotation for active fixed keys adds a
new encrypted random secret and selects it for new writes while retaining all
historical secret definitions for decryption. Metadata labels and active key
selections remain editable. For external env/file/configuration sources,
KeyHarbor cannot prevent a system operator from changing or removing secret
material outside KeyHarbor. No external encrypted files, conversation histories,
backups or ciphertexts are inspected or deleted. Their historical dependency
on a secret cannot be determined by KeyHarbor. Runtime `IEncryptionProfileService`
can return the secret to trusted PHP consumers; consumers must never log or
persist it. SettingsStore backend retention, audit logging, backup retention and
possible external transfers depend on the project implementation and cannot be
verified by this plugin alone. The new browser controls do not store secret
values in browser persistent storage. Key edits must be authorized server-side.

## Technical service credential extension

An administrator may create, edit, rotate, revoke, and permanently delete an HMAC-only credential for a technical service subject. The credential stores a stable service identifier, an issuing administrator's account metadata, an encrypted HMAC secret, a hash verifier, and exact method grants. The service identifier and granted operation names may be confidential operational metadata and are available only to authorized administrators. A verified service subject cannot be mapped to the issuer's human session through KeyHarborAuthentication. No read permission to Memora or other domain data is implied by successful signature verification or operation grants.

The administration UI shows the newly generated token only once and clears the on-screen value when the dialog closes; copying it transfers the secret to the operating-system clipboard, whose retention is outside KeyHarbor's control. A service expiry notification is directed at its configured notification recipient and links to the administrator UI; that address and any copy of the token remain subject to deployment-specific retention policies. Service credentials follow the same explicit revocation and deletion lifecycle as user credentials, and the same replay-state TTL.

Migration 002 adds columns and backfills preexisting user credentials without changing their owner identity; it does not remove historic records. Existing databases, backup copies, event logs and message provider queues must follow the host's documented deletion and retention rules. No claim is made about host-specific transfer jurisdictions, exact retention schedules, or external processors, which must be verified separately in the deployed system.

## Embedded administration headings (2026-10-27)

All four views use one localized `h3` with the same structure as the provider LLM view. Dialog headings
and their accessible names remain unchanged; no new ARIA landmarks are added. The markup change
does not change the credential or encryption operations, transmitted data, storage, retention,
recipients, or access-control decisions described above. Browser and screen-reader verification
remains necessary for the deployment; the standalone template test is not a WCAG compliance claim.

## ClientStack dialog integration (2026-10-27)

The four KeyHarbor displays use the ClientStack ModularDialog runtime
for their browser dialogs. It owns the modal focus management, scrolling and
close lifecycle. The existing KeyHarbor AJAX endpoints, server-side permissions,
secret storage, processing purposes, retention and recipients are unchanged.
One-time API credential tokens remain ephemeral in the browser DOM and are
cleared on dialog close, including keyboard and backdrop-driven closes where
permitted. Copying a token still places it in the operating-system clipboard,
which KeyHarbor cannot delete. No dialog content is written to browser
persistent storage by this integration. Deployment-specific accessibility
verification remains necessary and is not implied by the component switch.

## Settings tab feature access

KeyHarbor's personal credentials and administration Settings entries use
feature decisions and plugin-local translations. Direct KeyHarbor display
HTML/JSON entry points check the associated feature. The existing
credential service remains responsible for owner isolation, secret
handling, retention and revocation; a visible tab does not grant access to
other users' credentials.

## Browser cross-origin HTTP service exposure (2026-11-08)

The XRM host can opt in selected HTTPS browser Origins through its existing
static `IConfiguration`. KeyHarbor does not store these Origin choices as
per-token permissions, alter service grants, or add a CORS-specific credential
store. The host's CORS middleware checks only declared HTTP method/path
metadata, requested header names and Origin. A successful preflight does not
identify a person, consume a HMAC nonce, read a secret, start a session or
write credential state. The actual HTTP request remains subject to KeyHarbor
identity and service/operation checks. Approved browser clients may receive
already-authorized response data through their own applications; the host
operator must assess the trust and data-recipient implications of the Origins
it configures, in addition to any web-server/proxy logging and retention.
See `docs/http-services-and-browser-cors.md` for the actual configuration and
security boundaries. This documentation adds no KeyHarbor runtime processing.

## Paginated credential administration

The Administration and Service Credentials tabs share the existing administrator JSON endpoint. Each list request is independently authorized and includes search text, status, sort order and a bounded page number/size. Search may contain personal metadata such as owner names, logins, notification addresses and credential IDs; the server filters and counts the existing credential tables and returns only the requested page and the existing service catalog. The dedicated service list filters by service subject in the database. The same metadata and grant/constraint information as before are returned; secret hashes, encrypted secrets, nonces and tokens are excluded from the list JSON. The token remains available only on successful creation or rotation, is cleared from its dialog on close or view removal, and is copied only on the explicit user action. The grid and editors keep their data in memory, without localStorage or sessionStorage. The existing same-origin AJAX requests use `cache: no-store`; the instance-scoped template initializes after AJAX insertion, and removal of the view aborts pending requests, clears token/editor content and destroys its grid and dialogs. A delayed response cannot reopen a detached editor. Aborting a request cannot undo a completed mutation. No persistent table, recipient, external transfer or retention change is introduced. Host HTTP logging and cache behavior remain deployment responsibilities.

### Personal credential list pagination and lifecycle

The personal credential grid retrieves bounded pages (normally 50 records) through its existing same-origin AJAX JSON POST endpoint. Search and status filtering, sorting and count are evaluated in the same repository query implementation as administration but constrained in SQL to `subject_type=user` and the trusted current native owner ID. No request may choose a different owner or list technical subjects. List responses retain the current profile and service catalog and the existing credential metadata, not secret hashes, ciphertext, nonces or plaintext tokens. Search terms may contain user-entered personal metadata and are transmitted only to the existing host endpoint. Creation and rotation remain the only one-time plaintext-token responses; explicit copying transfers the value to the clipboard. The token and editor are cleared when closed or on tab removal. Instance removal aborts pending browser requests and destroys the grid and dialog; an already committed server mutation is not undone by an abort. The grid uses no persistent browser storage or extra recipient, database table or transfer. Server logging, backup and HTTP cache policies remain deployment responsibilities. No changes to encryption profile data processing or retention are introduced. Live host accessibility, native authorization and database integration remain separate verification requirements.

## Administration grid presentation

The localized Reload wording does not change credential reads, secret handling, authentication, authorization, retention or recipients.

## Fixed message definitions

The definition itself does not store user data. Custom text, additional locales and manual templates can contain personal data. MessageHub stores them in messaging_templates in the application SettingsStore until reset or removal. Include retained legacy data and backups in deletion reviews.

Personal expiration notices send only the native ID to MessageHub for preference resolution. The enabled external providers can receive key labels, public identifiers and expiry information. Restrict allowed channels accordingly. Queue and inbox copies have separate retention from credential records.

The native host account deletion operation can now call `ICredentialRepository::erasePersonalForOwner` to remove active, expired and revoked personal credentials, encrypted HMAC secrets and all associated grants. The database operation is transactional and scoped to the exact native ID and user subject. It preserves independently owned service subjects. The host must quiesce account activity and drain jobs before deletion and must not reuse the native ID until erasure succeeds. Service issuer/contact data, external notifications, security logs, nonce expiry and backups require the applicable separate retention and deletion procedures. No automatic host deletion hook or public erasure endpoint is installed.

## PrivacyDesk owner participation

KeyHarborPrivacyProvider is discovered through the existing IPrivacyProvider contract. It uses the selected DatabaseCredentialRepository behind ICredentialRepository. The existing `privacydesk.instance_id` and the selected default authority must match exactly.

- Access includes personal key metadata, lifecycle and notification markers and service/operation/resource grants. Technical service credentials expose only the verified account's issuer association and recorded login/name, not unrelated service contact information or grants. No tokens, hashes, ciphertext, nonces, or encryption keys are selected for export.
- Portability projects the personal credential label and notification language; the controller determines applicability.
- For authorized rectification, specify `KeyHarbor.scope = refresh_native_identity`. Current native account login and display name replace the stored copies for the exact owner/issuer. No arbitrary request-supplied identity, credential subject or grant is applied.
- For authorized erasure, specify `KeyHarbor.scope = revoked_personal_credential` and `KeyHarbor.credential_id`. Only a revoked personal credential for the exact native owner is erased through the existing repository deletion operation, with scoped row locking and transactional grant deletion. An unrelated or absent credential returns no data; an active credential requires revocation first.
- Account-wide erasure still requires the authorized host to quiesce activity. Service issuer erasure, external notification copies, logs and other derived data need their actual owners. General restriction/release, consent, and automatic credential retention with holds are not implemented by this projection.

The provider writes no archive, and adds no schema, job, credential type or setting. The existing PrivacyDesk workflow assembles and retains exports. The export projection is not a claim of full account erasure or compliance.

## Retired native account credential access (5.0.2)

Personal credential authentication and service grant use require that the existing
native usermanager resolve the exact credential owner. A retired or unavailable
account is denied. Credential rows, owner metadata and separate verified technical
service identities remain unchanged. No additional recipient or store is added.
