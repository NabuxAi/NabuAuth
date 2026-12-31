# Putting an app behind NabuAuth

Every Nabu product signs users in with one account. This is what it takes to add
one, end to end.

## 1. Decide the callback URL

NabuAuth matches `redirect_uri` **exactly** — not by prefix, because prefix
matching is how open redirectors happen. So the URL registered here has to be
character-for-character the path the app actually serves.

The apps registered today, and where each one really listens:

| App | Callback |
|---|---|
| NabuMotion (PKCE) | `https://motion.nabuxai.com/auth/nabu/callback` |
| Nabu beta (PKCE) | `https://beta.nabuxai.com/auth/nabu/callback` |
| NabuDesk | `https://desk.nabuxai.com/auth/nabu/callback` |
| NabuGen | `https://gen.nabuxai.com/auth/nabu/callback` |
| NabuVoice | `https://voice.nabuxai.com/auth/nabu/callback` |
| NabuWrite | `https://write.nabuxai.com/api/auth/nabu/callback` |
| NabuGate console | `https://gate.nabuxai.com/admin/api/nabu/callback` |
| ReelMind | `https://reelmind.nabuxai.com/panel/auth/callback` |
| NabuPilot (public client) | `https://pilot.nabuxai.com/virtual-office/`, `https://pilot.nabuxai.com/webapp/` |
| NabuChat | `https://chat.nabuxai.com/api/auth/callback/nabuauth` |
| NabuHub | `https://hub.nabuxai.com/auth/callback` |
| NabuCRM | `https://crm.nabuxai.com/auth/nabu/callback` |
| RASAD GCC | `https://rasad.nabuxai.com/api/auth/nabu/callback`, plus `rasad://oauth` for the native app |
| Imagen Studio | `https://imagen.nabuxai.com/auth/callback/nabu` |
| Nabu Rent | `https://rent.nabuxai.com/auth/nabu/callback` |
| Dana | `https://dana.nabuxai.com/api/auth/callback/nabuauth` |
| Instagram | `https://ig.nabuxai.com/auth/nabu/callback` |
| WhatsApp | `https://wa.nabuxai.com/auth/nabu/callback` |
| Telegram | `https://tm.nabuxai.com/auth/nabu/callback` |
| Facebook | `https://fb.nabuxai.com/auth/nabu/callback` |
| X | `https://x.nabuxai.com/auth/nabu/callback` |
| LinkedIn | `https://li.nabuxai.com/auth/nabu/callback` |
| Threads | `https://th.nabuxai.com/auth/nabu/callback` |
| YouTube | `https://yt.nabuxai.com/auth/nabu/callback` |
| Snapchat | `https://snap.nabuxai.com/auth/nabu/callback` |
| Social | `https://social.nabuxai.com/auth/nabu/callback` |

A redirect the app cannot own — a custom scheme like `rasad://oauth`, or
`http://localhost:…` for a developer's machine — may be registered, but the
server will only send a code to it when the request carries
`code_challenge_method=S256`. The client secret does not protect that path:
another app on the same device can claim the scheme, receive the code and hand
it to the real backend. PKCE is what stops it, so it is required there.

NabuWrite and the NabuGate console differ from the rest because their APIs are
mounted under `/api` and `/admin`. Getting this wrong does not fail quietly: the
user is stopped at NabuAuth with "redirect not allowed" before any code is
issued.

## 2. Register it in `apps.yaml`

```yaml
  - id: myapp
    name: My App
    description: What it does
    url: https://myapp.nabuxai.com
    redirect_uris:
      - https://myapp.nabuxai.com/auth/nabu/callback
    scopes: [openid, profile, email, offline]
    secret_env: NABUAUTH_SECRET_MYAPP
```

Only `wallet.write` needs thought: it is the scope that charges a user's
balance, and NabuGate holds it because metering is its job. An app that merely
displays a balance asks for `wallet`.

Add `public: true` for a client that cannot keep a secret (a SPA or mobile app);
it then must use PKCE and cannot use `client_credentials`. Add `hidden: true` to
keep a service client out of the dashboard launcher.

Two optional fields shape the sign-in screens:

- `brand:` — one of `telegram`, `whatsapp`, `instagram`, `facebook`, `x`,
  `linkedin`, `threads`, `youtube`, `snapchat`, `social` (`config.Brands`). It
  draws that platform's mark beside the app's name; any other value is refused
  at boot.
- `first_party: true` — skips the approval screen. Default `false`; YAML
  refuses a value that is not a boolean.

### `first_party`: approved by signing in

A first-party app is one the Nabu organisation runs itself, where signing in to
Nabu already is the person's choice to use it. For such an app,
`/oauth/authorize` records the grant as if the approval screen had been
answered and goes straight back with a code. That is what makes "sign in once,
every MCP gateway opens" work: a gateway's silent `prompt=none` request
succeeds on the **first** visit, not only after a one-time approval.

What it does not change:

- The `redirect_uri` must still match a registered one exactly, and PKCE is
  still required wherever it was (public clients, non-https redirects). Those
  checks run before consent is considered.
- With no Nabu session, `prompt=none` is still `login_required`.
- `prompt=consent` still shows the screen.
- The grant is a real, recorded one: it appears on the person's dashboard and
  can be disconnected there, which revokes that app's refresh tokens and so
  signs the person out of it. The next sign-in to the app records the grant
  again: disconnecting a first-party app signs out of it, it does not block it.

Apps on `nabuxai.com` need no flag: when the request's redirect is an `https`
address on `nabuxai.com` or below it, the approval screen is skipped in the same
way (`onNabuDomain`). The app must still be registered here. A redirect anywhere
else, or a request for `wallet.write`, still shows the screen.

Today only the MCP gateways carry the flag (`instagram-mcp`, `whatsapp-mcp`,
`telegram-mcp`, `facebook-mcp`, `x-mcp`, `linkedin-mcp`, `threads-mcp`,
`youtube-mcp`, `snapchat-mcp`, `social-mcp`), and a test keeps it that way.
Turning it on for another app is a decision that the app's scopes need no
separate approval — make it deliberately, and never for an app that asks for
`wallet.write`.

For any app that is not first-party, a silent sign-in works the same way once
the person has approved it: `prompt=none` returns a code, and before that it
returns `consent_required`, after which the app redirects interactively.

## 3. Generate the secret

```bash
openssl rand -base64 32
```

Set it as `NABUAUTH_SECRET_MYAPP` on the NabuAuth deployment **and** as
`NABUAUTH_CLIENT_SECRET` on the app. The secret never goes in `apps.yaml`, which
is why that file is safe to commit and to bake into the image.

An app whose secret is missing is still registered, but it cannot complete a
token exchange. NabuAuth says so in its startup log rather than letting the
failure surface later inside a redirect.

## 4. Redeploy NabuAuth

Clients are upserted from `apps.yaml` at boot. The file is the source of truth —
there is no dashboard that can contradict it.

## 5. Implement the app side

A Nabu account is the way in, not one option beside a password form. Every app
redirects `/login` straight here, or leads with the Nabu button and collapses its
own fields behind one click, and hides local self-registration — accounts come
from one place now.

Keep the local password path reachable but unadvertised (`?local=1`, or
`NABUAUTH_PRIMARY=false` to put it back in front). If single sign-on were the
only door, an outage here would lock every app in the ecosystem out at the same
moment, and the NabuGate console — the tool for fixing exactly that — would be
locked with them.



Four moving parts, in this order:

1. **Start** — generate a `state` and a PKCE verifier, keep both server-side,
   and redirect to `/oauth/authorize` with the verifier's SHA-256 hash as
   `code_challenge`.
2. **Callback** — refuse anything whose `state` does not match the flow this
   browser started, *before* making any token request.
3. **Exchange** — POST to `/oauth/token` with the code, the verifier and the
   client secret. Read the profile from `/api/v1/user`.
4. **Session** — match the account on email, adopt an existing local user rather
   than duplicating it, and issue your own session.

The verifier must never leave the server. Only its hash goes in the redirect;
that is the whole point of PKCE, and it is what makes a code captured in transit
useless to whoever captured it.

Where the app has no server-side session for an anonymous visitor, the state and
verifier can travel in a cookie — but sign it. An unsigned cookie lets a visitor
forge a state to match a code they obtained elsewhere. NabuGen, NabuWrite and the
NabuGate console all do this with an HMAC keyed on the client secret.

## 6. Gate the console differently

Authentication is not authorisation. NabuAuth proves who someone is; it says
nothing about whether they may administer a gateway that holds provider secrets
and mints tokens. The NabuGate console therefore checks an explicit allow-list
(`NABU_CONSOLE_NABUAUTH_ADMINS`) after a successful sign-in, and refuses to
offer single sign-on at all when that list is empty — an empty list must read as
"nobody", never as "everyone".

## Where accounts come from

Sign-up is closed in production, so nobody self-registers. An administrator adds
people at `/admin/users`; the password is generated, shown once, and never
stored in readable form. Disabling an account there also ends its sessions and
refresh tokens, or the decision would not take effect until they expired.

The first account on a fresh deployment has nobody to create it, so it is either
claimed through the sign-up form — open only while the database has no users at
all — or made from a shell:

```bash
docker compose exec app /app/nabuauth -create-user you@example.com -name "You" -admin
```

There is no emailed password reset, because this deployment has no outbound
mail; `-reset-password <email>` does the same job from the same shell.

## What the server refuses

Worth knowing before debugging a failed sign-in, since each of these is
deliberate and verified in production:

- An app sending another app's callback is refused with no redirect at all.
- Only NabuGate may request `wallet.write`; every other app asking for it gets
  `invalid_scope`.
- An unknown `client_id` renders an error page rather than bouncing anywhere.
- A code is single-use, and a refresh token works exactly once.

## Refresh tokens rotate

`/oauth/token` returns a new refresh token every time and revokes the one just
used. Persist the replacement or the next refresh fails. This is deliberate: a
stolen refresh token then works at most once, and the theft shows up as the
legitimate client suddenly being refused.
