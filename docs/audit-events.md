<!-- Generated from each module's Contracts/{Module}Events.cs. Do not edit. Regenerate: dotnet run --project tests/Architecture/Generator -->

# Audit event catalogue

Every audit type code Gatekeep writes, declared in its module's contract. Codes are `{domain}.{object}.{action}` and a public contract: removing or renaming a published code is a contract break, which the generator refuses and `AuditCatalogueTests` fails on. Each code's outcome is declared with it and never stored: a Log search by outcome is a search by the codes that have it.

| Code | Module | Outcome | Summary | FR-40 class |
| --- | --- | --- | --- | --- |
| `admin.access.denied` | Admins | Failure | An Admin was refused a capability. The target is the path's Tenant ID as sent, which may not exist. Past 30 per Admin in 15 minutes, only logged. Holds no capability name. | None |
| `admin.credential.registered` | Admins | Success | An Admin registered a WebAuthn credential. Holds no credential ID, public key, challenge or user handle. | None |
| `admin.credential.removed` | Admins | Success | An Admin removed one of their WebAuthn credentials. Holds no credential ID or public key. | None |
| `admin.credential.sign_count_regressed` | Admins | Failure | A sign-in with an Admin's WebAuthn credential was refused because its signature counter went backwards: it may be cloned. | None |
| `admin.cross_tenant.rejected` | Admins | Failure | An Admin holding no Tenant Role in this Tenant was refused a request in it. Past 30 refusals per Admin in 15 minutes, only logged. Holds no capability name. | Rejected cross-Tenant attempts |
| `admin.enrolment.issued` | Admins | Success | gatekeep recover-admin issued a single-use 15-minute enrolment for an Admin, after its Security Alert and off-server record. Holds no value or hash. | None |
| `admin.enrolment.used` | Admins | Success | An Admin's recover-admin enrolment was used to end their Sessions and start one that reaches only credential registration. Holds no value or hash. | None |
| `admin.fresh_assertion.failed` | Admins | Failure | A fresh assertion whose signature verified over an Admin's own WebAuthn credential was refused. Holds no credential ID, challenge or binding. | None |
| `admin.fresh_assertion.verified` | Admins | Success | An Admin confirmed a sensitive action with a fresh WebAuthn assertion. Holds no credential ID, challenge, binding or Session ID. | None |
| `admin.recovery_code.issued` | Admins | Success | An Admin confirmed they saved an offline Recovery Code, which can now be used once. Holds no code or HMAC. | None |
| `admin.recovery_code.used` | Admins | Success | An Admin's offline Recovery Code was used to start a Session that reaches only credential registration. Holds no code or HMAC. | None |
| `admin.session.revoked` | Admins | Success | A credential removal, a Recovery Code or a recover-admin enrolment ended a live Admin Session as revoked. Holds no Session ID. | None |
| `admin.session.signed_out` | Admins | Success | An Admin signed out, which ended their Admin Session. Holds no Session ID. | None |
| `admin.session.superseded` | Admins | Success | A sign-in in the same browser ended a live Admin Session as superseded. Holds no Session ID. | None |
| `admin.setup.completed` | Admins | Success | An Admin came to hold two WebAuthn credentials, or one and an offline Recovery Code, which completed setup and made their Session full. | None |
| `admin.signin.failed` | Admins | Failure | A sign-in whose signature verified over an Admin's WebAuthn credential was refused. Holds no credential ID, challenge or user handle. | None |
| `admin.signin.succeeded` | Admins | Success | An Admin signed in with a WebAuthn credential and a full Admin Session started. Holds no credential ID, challenge, user handle or Session ID. | None |
| `audit.retention.checkpoint` | Audit | Success | Retention deleted a chain's sealed prefix past the Log period. Names the last deleted row's epoch, seq and hash. | None |
| `authentication.email_code.failed` | Authentication | Failure | A one-time email code was spent by too many wrong attempts. Anonymous; the target is the User. | Sign-ins and failures |
| `authentication.email_code.sent` | Authentication | Success | A one-time email code was issued and its email queued. Anonymous; the target is the User. The code isn't in the event. | Sign-ins and failures |
| `authentication.email_recovery.cancelled` | Authentication | Success | An email recovery of a User's account was cancelled through its notice's link. The Actor is anonymous; the User is the target. | Sign-ins and failures |
| `authentication.email_recovery.started` | Authentication | Success | An email recovery of a User's account was started through its offer link; its enrol link follows after a 24-hour delay. The Actor is anonymous; the User is the target. | Sign-ins and failures |
| `authentication.email_recovery.succeeded` | Authentication | Success | A User recovered their account by email with a new Passkey; their other credentials and Sessions ended. The User is Actor and target. | Sign-ins and failures |
| `authentication.enrolment.required` | Authentication | Success | The Tenant's MFA policy sent a User with no Passkey or Factor to enrol one before any Session. The User is Actor and target. | Sign-ins and failures |
| `authentication.mfa.failed` | Authentication | Failure | A User's second factor at the MFA challenge failed: a wrong or reused code, or a refused key or passkey. The User is Actor and target. | Sign-ins and failures |
| `authentication.passkey_signin.failed` | Authentication | Failure | A Passkey sign-in at Hosted Login was refused after the Passkey's signature verified. Anonymous; the target is the User. | Sign-ins and failures |
| `authentication.passkey_signin.succeeded` | Authentication | Success | A User signed in with a Passkey at Hosted Login, and a Session started. The User is Actor and target. | Sign-ins and failures |
| `authentication.recovery_login.failed` | Authentication | Failure | A Recovery Code entered at Login was refused. Anonymous, with no target, whatever the account; no email or code. | Sign-ins and failures |
| `authentication.recovery_login.succeeded` | Authentication | Success | A User signed in with a Recovery Code from Login and a new Passkey, and a Session started. The User is Actor and target. | Sign-ins and failures |
| `authentication.signin.failed` | Authentication | Failure | A password sign-in at Hosted Login failed. Anonymous; the target is the User when the account exists. | Sign-ins and failures |
| `authentication.signin.succeeded` | Authentication | Success | A User signed in with their password at Hosted Login, and a Session started. The User is Actor and target. | Sign-ins and failures |
| `authentication.signin_transaction.completed` | Authentication | Success | An authenticated sign-in transaction completed its authorization request, and can't be used again. The caller is anonymous. | None |
| `authentication.signin_transaction.extended` | Authentication | Success | A sign-in transaction's 30-minute sliding life was extended: its Login page was opened, Keep going was chosen or its email was recorded. Anonymous. | None |
| `authentication.signin_transaction.identified` | Authentication | Success | A sign-in transaction recorded the email entered at Login. The caller is anonymous, and the email isn't in the event. | None |
| `authentication.signin_transaction.refused` | Authentication | Failure | A Hosted Login request was refused: its sign-in transaction was missing, completed, another Application's or not at that step, or its Origin or CSRF token was wrong. Anonymous. | None |
| `authentication.signin_transaction.started` | Authentication | Success | A sign-in transaction began for an Application. The caller is anonymous, so no person is named. | None |
| `bootstrap.admin.created` | Admins | Success | The bootstrap token was claimed: the first Admin was created as Deployment Owner and bootstrap completed. Holds no token or hash. | None |
| `bootstrap.token.issued` | Admins | Success | gatekeep init issued the first one-time bootstrap token. It expires 15 minutes after issue. Holds no token or hash. | None |
| `bootstrap.token.reissued` | Admins | Success | gatekeep init reissued the bootstrap token, voiding the previous one. It expires 15 minutes after issue. Holds no token or hash. | None |
| `deployment.restore.completed` | Operations | Success | gatekeep restore restored the Deployment from an off-server backup of the same release and cleared the restore gate. Changes after the backup are lost. | None |
| `directory.api.created` | Directory | Success | An API was created with its identifier, which can't be changed. Names the API only. | None |
| `directory.api.grant_removed` | Directory | Success | A machine-to-machine Application's authorization on an API was removed: its next token for the API carries no Permission. Names the API only. Removing a grant that doesn't exist writes no event. | None |
| `directory.api.grant_updated` | Directory | Success | The Permissions of an API granted to a machine-to-machine Application were changed. The next token it gets carries only those. Names the API only. A save that changes nothing writes no event. | None |
| `directory.api.permission_added` | Directory | Success | A Permission was added to an API. Names the API only. | None |
| `directory.api.permission_removed` | Directory | Success | A Permission was removed from an API. Names the API only. | None |
| `directory.api.updated` | Directory | Success | An API's offline access, RBAC or token lifetimes were changed. Names the API only. A save that changes nothing writes no event. | None |
| `directory.application.created` | Directory | Success | An Application was created. Names the Application only: no client secret is created with it, and any secret is stored only as its hash. | None |
| `directory.application.deleted` | Directory | Success | An Application was deleted: hidden at once, its secrets, refresh tokens and grants revoked. Access tokens it holds stay valid until they expire. Names the Application only. | None |
| `directory.application.prod_callback_added` | Directory | Success | A callback URL was added to an Application in a Prod Tenant, after a fresh assertion. Names the Application only, never the URL. | None |
| `directory.application.updated` | Directory | Success | An Application's callback, logout or web origin URLs or its grant types were changed. Names the Application only, never a URL. A save that changes nothing writes no event. | None |
| `directory.application_connection.updated` | Directory | Success | A Connection was turned on or off for an Application. Names the Application only and records no value. A toggle that changes nothing writes no event. | None |
| `directory.client_secret.created` | Directory | Success | A client secret was created for an Application. Names the Application only: the secret is shown once to its creator and stored only as its hash. | None |
| `directory.client_secret.revoked` | Directory | Success | One of an Application's client secrets was revoked, or a rotated-out secret was ended early: it is refused at once. Names the Application only, never a secret. | None |
| `directory.client_secret.rotated` | Directory | Success | An Application's client secret was rotated: a new secret was created, and the old one stays valid for 24 hours unless ended sooner. Names the Application only, never a secret. | None |
| `directory.connection.password_policy_updated` | Directory | Success | The password policy of the Tenant's database Connection was changed. Records no value. A save that changes nothing writes no event. | None |
| `directory.connection.updated` | Directory | Success | Sign-up was turned on or off for the Tenant's database Connection. Records no value. A save that changes nothing writes no event. | None |
| `directory.role.created` | Directory | Success | A Role was created. Names the Role only. | None |
| `directory.role.deleted` | Directory | Success | A Role was deleted, with every Permission it held. Names the Role only. | None |
| `directory.role.permission_added` | Directory | Success | One of an API's Permissions was added to a Role. Names the Role only. | None |
| `directory.role.permission_removed` | Directory | Success | A Permission was removed from a Role, or from its API while the Role held it. Names the Role only. | None |
| `directory.role.updated` | Directory | Success | A Role's name or description was changed. Names the Role only. A save that changes nothing writes no event. | None |
| `directory.user.role_assigned` | Directory | Success | A Role was assigned to a User: their next token for an API with RBAC on carries its Permissions. Names the User only. | None |
| `directory.user.role_removed` | Directory | Success | A Role was removed from a User, or deleted while the User held it: their next token or refresh no longer carries its Permissions. Names the User only. | None |
| `identity.passkey.created` | Identity | Success | A User created a Passkey after email verification; their other Sessions ended and a security notice was sent. The User is Actor and target; no credential data. | Factor events |
| `identity.passkey.removed` | Identity | Success | A User's Passkey was removed when they recovered their account with a Recovery Code and created a new one. The User is Actor and target; no credential data. | Factor events |
| `identity.password.reset` | Identity | Success | A User reset their password with a reset link; every Session and Token Family of theirs ended. The User is Actor and target. | Password resets |
| `identity.recovery_code.used` | Identity | Success | A User's Recovery Code was used, at the MFA challenge or at Login for a Passkey-only account, and can't be used again. The User is Actor and target; no code. | Recovery Code events |
| `identity.recovery_codes.issued` | Identity | Success | A User confirmed they saved the Recovery Codes an enrolment issued; only from then do the codes count, and any used codes of an earlier set are gone. The User is Actor and target; no code. | Recovery Code events |
| `identity.security_key.added` | Identity | Success | A User enrolled a security key; their other Sessions ended and a security notice was sent. The User is Actor and target; no credential data. | Factor events |
| `identity.security_key.removed` | Identity | Success | A User's security key was removed when they recovered their account with a Recovery Code and created a new Passkey. The User is Actor and target; no credential data. | Factor events |
| `identity.totp_factor.added` | Identity | Success | A User enrolled an authenticator app; their other Sessions ended and a security notice was sent. The User is Actor and target; no seed or code. | Factor events |
| `identity.user.blocked` | Identity | Success | An Admin blocked a User, who can't sign in until unblocked; every Session and Token Family of theirs ended. The Admin is Actor and the User the target. | None |
| `identity.user.created` | Identity | Success | An Admin created a User, unverified and with no password. The Admin is Actor and the User the target; never the email. | None |
| `identity.user.deleted` | Identity | Success | An Admin deleted a User: hidden at once, every Session and Token Family of theirs ended, and their rows purged by an Operation. The Admin is Actor and the User the target; never the email. | None |
| `identity.user.email_verified` | Identity | Success | A User's email was verified by a link, which activated the password it was sent for and removed any other pending one. Names the User only. | None |
| `identity.user.erased` | Identity | Success | A Tenant Owner or machine client erased a User: deleted, access ended, and their rows and Log detail queued for purge. The Admin or client is Actor and the User the target. | None |
| `identity.user.exported` | Identity | Success | A Tenant Owner or machine client exported a User's data, logged before any of it was sent. The Admin or client is Actor and the User the target; nothing of the export. | None |
| `identity.user.password_set` | Identity | Success | A User set their first password with an Admin's link, which verified their email. The User is Actor and target. | None |
| `identity.user.signed_up` | Identity | Success | A sign-up gave a User a new password, pending its email's verification unless a Dev Tenant turned that off. Names the User only, never the email or password. | None |
| `identity.user.unblocked` | Identity | Success | An Admin unblocked a User, who can sign in again. The Admin is Actor and the User the target. | None |
| `identity.user.verification_sent` | Identity | Success | An Admin sent a User a link to set its password and verify its email; any earlier unused one stopped working. Never the link. | None |
| `keys.signing_key.created` | Keys | Success | A Tenant's replacement next Signing or Management key was created in key custody. Names no key. | Key operations |
| `keys.signing_key.destroyed` | Keys | Success | A Tenant's retired or revoked Signing or Management key was destroyed in key custody. Names no key. | None |
| `keys.signing_key.destruction_failed` | Keys | Failure | Key custody failed to destroy a Tenant's retired or revoked Signing or Management key; the destruction retries. Names no key. | None |
| `keys.signing_key.promoted` | Keys | Success | A Tenant's next Signing or Management key became current. Names no key. | Key operations |
| `keys.signing_key.promoted_unaged` | Keys | Success | A revoked Signing Key's next key became current before it had been published for 15 minutes; relying parties may not have it yet. Names no key. | Key operations |
| `keys.signing_key.retired` | Keys | Success | A Tenant's previous Signing or Management key retired and its destruction was queued. Names no key. | None |
| `keys.signing_key.revoked` | Keys | Success | A Tenant Owner revoked a Signing Key: it left the JWKS and its private material is queued for destruction. Names no key. | Key operations |
| `keys.signing_key.rotated` | Keys | Success | A Tenant's Signing or Management key was rotated, by the daily rotation or a Tenant Owner: current became previous. Names no key. | Key operations |
| `keys.tenant_keys.provisioned` | Keys | Success | A Tenant's missing Signing Keys, Management keys or token protection key were created in key custody. Names no key. | None |
| `keys.transit_key.swept` | Keys | Success | A Signing or Management key at least 24 hours old, named by no row when checked, was deleted from key custody. Names no key. | None |
| `notifications.email.held_back` | Notifications | Failure | An email to a User was dropped: the User's per-recipient email limit was reached. Records no address, link or code. | None |
| `notifications.email.sent` | Notifications | Success | An email to a User was accepted by the Tenant's provider. Records no address, link or code. | None |
| `notifications.email.undeliverable` | Notifications | Failure | An email to a User couldn't be delivered and won't be retried. Records no address, link or code. | None |
| `notifications.email_provider.removed` | Notifications | Success | A Tenant Owner removed the Tenant's email provider and its stored secret. | None |
| `notifications.email_provider.updated` | Notifications | Success | A Tenant Owner saved the Tenant's email provider. Records no setting, address or secret. | None |
| `operations.job.dead` | Operations | Failure | A job used its last attempt and went dead. Only its fixed failure code is kept. | None |
| `operations.operation.retried` | Operations | Success | An Admin retried a failed Operation's failed steps. Names the Operation's Tenant only, when it has one. | None |
| `protocol.client.cross_tenant_rejected` | Protocol | Failure | A client credential issued by another Tenant was refused at this Tenant's token endpoint. Names nothing of the other Tenant. | Rejected cross-Tenant attempts |
| `protocol.conformance.pkce_relaxed` | Protocol | Success | An authorization request without PKCE was allowed for the conformance Tenant, a Dev Tenant named by GATEKEEP_CONFORMANCE_TENANT. | None |
| `sessions.access.revoked` | Sessions | Success | Sessions in scope ended and their Token Families and tokens were revoked. User scope targets the User. | Session and token revocation |
| `sessions.expired_state.purged` | Sessions | Success | The hourly purge deleted the Tenant's expired tokens, empty Token Families, over Sessions with no family, and sign-in transactions over an hour past expiry. | None |
| `sessions.session.rotated` | Sessions | Success | A User authenticated again in a browser holding their live Session, so its identifier was replaced and the old one stopped working. Names the User only. | None |
| `sessions.session.started` | Sessions | Success | A User's Session started. Names the User only: the Session ID is stored only as its hash. | None |
| `tenancy.tenant.activated` | Tenancy | Success | A Tenant's creation Operation succeeded: its settings exist and its Tenant Subdomain now resolves. | None |
| `tenancy.tenant.created` | Tenancy | Success | A Deployment Owner created a Tenant and became its Tenant Owner, and its creation Operation started. Names the Tenant only. | None |
| `tenancy.tenant.deleted` | Tenancy | Success | A Tenant's deletion Operation succeeded: every module's Tenant data is purged and its keys are destroyed. Its Logs are kept until their retention ends. | None |
| `tenancy.tenant.deletion_started` | Tenancy | Success | A Deployment Owner deleted a Tenant after typing its Tenant Subdomain and a fresh WebAuthn assertion: its host stops resolving, its roles end, its deletion Operation starts. Names the Tenant only. | None |
| `tenancy.tenant.label_changed` | Tenancy | Success | A Tenant Owner changed a Tenant's environment label, other than removing Prod. Names the Tenant only. | None |
| `tenancy.tenant.mfa_policy_lowered` | Tenancy | Success | A Tenant Owner lowered a Tenant's MFA policy to Never or allowed email recovery under Never, after a fresh WebAuthn assertion. Records no value. | None |
| `tenancy.tenant.mfa_policy_updated` | Tenancy | Success | A Tenant Owner raised a Tenant's MFA policy or changed its allowed Factors or email recovery, without lowering it. Records no value. | None |
| `tenancy.tenant.prod_label_removed` | Tenancy | Success | A Tenant Owner removed a Tenant's Prod label after a fresh WebAuthn assertion. No setting changed with it. | None |
| `tenancy.tenant.settings_updated` | Tenancy | Success | A Tenant's terms URL, default audience, Dev-only email verification or Passkey offer setting was changed. Records no value. | None |

## FR-40 Tenant Log classes

Each class a Tenant's Log must cover, and the codes that prove it. A pending class names the story that adds its event; `EventClassTests` fails once that story is done and the class is still pending.

| Class | Codes | Status |
| --- | --- | --- |
| Sign-ins and failures | `authentication.email_code.failed`, `authentication.email_code.sent`, `authentication.email_recovery.cancelled`, `authentication.email_recovery.started`, `authentication.email_recovery.succeeded`, `authentication.enrolment.required`, `authentication.mfa.failed`, `authentication.passkey_signin.failed`, `authentication.passkey_signin.succeeded`, `authentication.recovery_login.failed`, `authentication.recovery_login.succeeded`, `authentication.signin.failed`, `authentication.signin.succeeded` | Proved |
| Password resets | `identity.password.reset` | Proved |
| Email changes | None yet | Pending: Story 16.8 |
| Factor events | `identity.passkey.created`, `identity.passkey.removed`, `identity.security_key.added`, `identity.security_key.removed`, `identity.totp_factor.added` | Proved |
| Recovery Code events | `identity.recovery_code.used`, `identity.recovery_codes.issued` | Proved |
| Session and token revocation | `sessions.access.revoked` | Proved |
| Admin changes | None yet | Pending: Story 8.2 |
| Key operations | `keys.signing_key.created`, `keys.signing_key.promoted`, `keys.signing_key.promoted_unaged`, `keys.signing_key.revoked`, `keys.signing_key.rotated` | Proved |
| Management API grants | None yet | Pending: Story 17.2 |
| Token Family revocations | `sessions.access.revoked` | Proved |
| Rejected cross-Tenant attempts | `admin.cross_tenant.rejected`, `protocol.client.cross_tenant_rejected` | Proved |
