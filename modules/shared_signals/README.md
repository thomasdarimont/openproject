# OpenProject Shared Signals

Makes OpenProject a receiver of the [OpenID Shared Signals Framework](https://openid.net/specs/openid-sharedsignals-framework-1_0.html)
(SSF). When the identity provider users log in with ends one of their sessions, it pushes a CAEP
`session-revoked` event to OpenProject, and OpenProject deletes the sessions that came from it. The user is
logged out with the next request, without OpenProject asking the identity provider.

It is made for Keycloak as OpenID Provider and SSF transmitter and builds on
[easyssf-ruby](https://github.com/easyssf/easyssf-ruby), which verifies the security event tokens (SETs),
manages the stream and serves the push endpoint.

## Configuration

For environment-only configuration, the default is to reuse an OpenID Connect provider configured under
*Administration → Authentication → OpenID providers*. Its issuer, token endpoint and client credentials
are used unless overridden:

| Environment variable | Default | |
|---|---|---|
| `OPENPROJECT_SSF_ENABLED` | `false` | Switches the receiver on. |
| `OPENPROJECT_SSF_PROVIDER` | the only provider | The slug of the OpenID Connect provider that is the SSF transmitter (`oidc-keycloak`). Required once there are several. |
| `OPENPROJECT_SSF_PUSH__URL` | `https://<host name>/auth/ssf/push/<alias>` | How the transmitter reaches an alias-specific push endpoint, if not under the public host name. |
| `OPENPROJECT_SSF_PUSH__SECRET` | derived from the secret key base | The bearer token the transmitter sends with every SET. It is handed to the transmitter when the stream is created. |
| `OPENPROJECT_SSF_RECEIVER_*` | | Any setting of `easyssf.receiver`, merged over the derived ones. One underscore separates the levels, two stand for a dash: `OPENPROJECT_SSF_RECEIVER_ALLOW__INSECURE__HTTP=true`, `OPENPROJECT_SSF_RECEIVER_STREAM_EVENTS__REQUESTED='[CaepSessionRevoked, CaepCredentialChange]'`. |

The same settings can be given as `shared_signals` in `config/configuration.yml`. `bundle exec rake ssf:status`
shows what the receiver is configured with, `bundle exec rake ssf:register` registers the stream at once and
prints it.

### Administration

Administrators with the SSO enterprise feature can configure the receiver under
*Administration → Authentication → Shared Signals*. Enter the SSF transmitter issuer and, separately,
the OpenID Connect issuer used for stream management. The receiver derives SSF metadata locations from
the transmitter issuer. When settings are saved, it discovers the token endpoint from the OpenID Connect
issuer's `/.well-known/openid-configuration`; its metadata issuer must match exactly. Discovery and the
token endpoint are subject to OpenProject's SSRF protection. Saving an enabled configuration requires
the discovery endpoint to be reachable.

Choose either credentials from an existing OpenID Connect login provider or a separate client ID and
secret. A separate secret is encrypted and never displayed; leave it blank to retain the existing secret.
The OAuth issuer can differ from both the transmitter and the selected credentials provider. The client
must be authorized to manage streams at the transmitter.

For each supported CAEP, RISC or SCIM event, choose
not to request it, request it without an action, log out a named session or all sessions, lock, unlock, or
delete the user. Actions are not inferred from the event name: choose them only for events and transmitters
you trust. A session logout also ends all sessions when the event names a user but no session.

Saving the form overrides the corresponding environment settings, including the transmitter issuer and
OAuth client and token endpoint, delivery URL, requested events and session-termination behavior. Other advanced
receiver settings remain in effect. Saving an enabled configuration schedules stream registration; use
*Register or refresh stream* to request it immediately. Until the form is saved, existing environment
configuration and its default behavior are unchanged. The transmitter must support the requested events
and be configured to emit them.

Push is the default delivery method. Poll delivery is shown but is not yet available. For push, choose
the generated bearer token, a custom complete `Authorization` header value, or no authorization header.
Without a header, requests still require a valid signed SET from the configured transmitter, but have no
additional header authentication. A custom header is stored encrypted and is not displayed again; leave
the field blank to retain it. Stream registration refreshes the header at the transmitter because the
transmitter does not disclose its stored value. Header changes take effect at the receiver immediately
and are sent to the transmitter when registration succeeds.

Subjects with an issuer are matched against available OpenID Connect login providers by that issuer,
independently of the SET's transmitter issuer. Exactly one provider must match; ambiguous or unknown
issuers cause no action. The transmitter must therefore be trusted to assert subjects from every matching
login provider. For subjects without an issuer, including SCIM, email and session-only subjects, select
an optional fallback login provider. Without a fallback, these subjects cause no action. For SCIM, also
choose an explicit `externalId` mapping: the provider's OIDC subject or the OpenProject user ID.
The latter also requires a link to the fallback provider. The default is no SCIM mapping. SCIM events do
not create users or provision attributes. Account lock, unlock and delete require an issuer-and-subject
or a mapped SCIM identifier; they do not act on email-only subjects.

Locking ends the user's sessions and records that SSF performed the lock. Unlock is opt-in and only
reverses an unchanged SSF lock; a later user change prevents automatic unlock. Duplicate or older account
events are ignored, including events with the same timestamp. Deletion is asynchronous, irreversible and
subject to OpenProject's administrator-deletion and last-administrator safeguards. A rejected account
action is reported as an error so the transmitter can retry.

### Keycloak

Keycloak needs the `ssf` feature (`--features=ssf`) and the transmitter enabled for the realm
(`ssf.transmitterEnabled`). The client used for stream management additionally needs

* *Service accounts roles* enabled: OpenProject manages its stream with the client credentials grant,
* the optional client scopes `ssf.read` and `ssf.manage`,
* the attributes `ssf.enabled = true`, `ssf.defaultSubjects = ALL` and the push URL of OpenProject in
  `ssf.validPushUrls`.

The realm of the [easyssf examples](https://github.com/easyssf/easyssf-ruby/tree/main/examples/keycloak) shows
such a client (`example-oidc-client`).

## What happens

1. On login, the OpenID Connect module links the OpenProject session to the `sid` of the ID token
   (`oidc_user_session_links`) and the user to the `sub` (`user_auth_provider_links`). Nothing changes there.
2. The background worker registers the configured push stream (by default for `CaepSessionRevoked`) at the transmitter
   (`SharedSignals::RegisterStreamJob`, after a deployment and every ten minutes).
3. The transmitter posts SETs to `/auth/ssf/push/<alias>`. The receiver checks any configured `Authorization` header, the signature,
   the issuer and the audience of the stream.
4. `OpenProject::SharedSignals::SessionTerminator` deletes the sessions the subject of the event names:
   * a session (`sid`): the sessions linked to it,
   * only a user (`iss` and `sub`, or an email address; Keycloak names the session `ALL` when it revokes all
     sessions of a user): every session of that user.

   Autologin tokens that would start a new session are deleted with them. Only users linked to a provider
   matching the subject issuer are considered; issuer-less subjects use the fallback provider.

The web processes start no threads. A web worker looks its stream up when the first SET reaches it, and
answers `503` until it could, so the transmitter delivers the SET again. Ending a session twice does no harm,
which is why the receiver's in-memory de-duplication per process suffices.

## Limits

* One transmitter. A named-session logout affects sessions linked to the provider; a user-wide logout
  also ends that user's other sessions.
* Access tokens of the identity provider that are used as bearer tokens of the API are not revoked.

## Tests

```sh
bundle exec rspec modules/shared_signals/spec
```

The specs use the in-process test transmitter of `easyssf-test`; neither Keycloak nor the network is needed.
