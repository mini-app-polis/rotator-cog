# Secrets

Doppler is where every secret is edited, once, in
`mini-app-polis-secrets` (`prd` and `dev`). Everything that reads one
holds a reference to it in a Doppler project of its own: each Railway
service, each Lambda worker (through Parameter Store) and each
repository's GitHub Actions secrets and variables. A value written to the
secrets project reaches all of them through Doppler's syncs, so a
rotation writes Doppler and nothing else.

The rotator covers the secrets project only. A value is a secret if it has
to be rotated after a breach; one that never needs rotating (a public key,
an identifier, a timestamp) is a setting, held in
`mini-app-polis-settings`, and has no inventory entry. `rotate.py check`,
the sweep's drift report and the worker read and write the secrets
project alone, and the rotator's Doppler tokens reach nothing else.

- `inventory.yaml`: every secret by name. It records what each one
  can do, where it is held, how to rotate it and how to check the new
  value. It never holds a value.
- The record of every rotation is kept by the API, not here: one event
  per rotation of a secret in a Doppler config, at
  `/v1/secrets/rotation-events`. `scripts/rotate.py` writes it as the
  machine owner-console and reads it back to say what is due.
- `../scripts/rotate.py`: does the rotation.

## Using it

```sh
doppler run --project owner-session --config prd -- uv run scripts/rotate.py list --due   # what is overdue
uv run scripts/rotate.py check                      # Doppler mini-app-polis-secrets prd vs the inventory
doppler run --project owner-session --config prd -- uv run scripts/rotate.py rotate OPENAI_API_KEY --reason "routine"
doppler run --project owner-session --config prd -- uv run scripts/rotate.py rotate --kind machine-key --reason "routine" --dry-run
```

Prerequisites on the Mac: `doppler` (logged in), `aws` (profile
`miniapppolis`), `curl`.

Reading or writing the record (`list`, `rotate`, `verify`, `pg-roles`)
presents `OWNER_CONSOLE_API_KEY`, the key of the machine owner-console
(role secrets-rotator). It lives in the secrets project and reaches the script only
through `doppler run` with your own Doppler login, from the `owner-session`
project's `prd` config, since the production API keeps the record whatever
config is rotated. It is never stored on the workstation, and rotate.py
removes it from its environment once read, so no command it runs inherits
it. Without it, or when the API refuses it, the script stops with a
one-line reason. The key is in `inventory.yaml` and is rotated like every
other machine key.

Each run:

1. **Mint and store.** Machine keys and generated values are minted here
   and piped to Doppler. AWS keys are minted with
   `aws iam create-access-key`. A manual secret whose entry has `mint` is
   minted with the provider's CLI or API under your own login (Doppler's
   tokens, with `doppler`), and one held outside Doppler is put in its
   Parameter Store `parameter` or its `doppler` project/config. If minting
   fails, the console steps take over. A console-issued value
   is pasted at a hidden prompt, or, for a `download` entry, picked up from
   ~/Downloads and the file deleted. A `reauth` token (Spotify, TIDAL) is
   renewed after the redeploy: rotate.py opens the API's sign-in link and
   waits for the token's new issue date in Doppler.
2. **Redeploy.** The script lists the Railway services that read the
   secret at boot and waits until they have been redeployed. Lambda
   workers re-read Parameter Store on every invocation and need nothing.
3. **Verify.** The inventory's `verify` command runs under `doppler run`,
   so the value reaches it as an environment variable. Machine keys are
   checked against `GET /v1/identity/whoami`.
4. **Revoke the old value.** Old AWS keys are deleted automatically. For a
   minted secret the script lists the provider's other tokens and revokes
   the ones you pick. For console-issued values it prints the step and asks
   for confirmation.
5. **Record.** One event per secret goes to the API. A rotation is
   `ok` if its check passed and `failed` if it did not. One with no
   automatic check is recorded `unchecked`: it counts as rotated, and a
   broken value shows up in the failures of whatever uses it. `verify`
   re-runs the checks later and rewrites the latest event's result;
   `verify --dry-run` runs them and records nothing, to try a new or
   changed check without marking a rotation failed.

There are two modes:

- **Routine** (the default) keeps the old credential until the new one
  verifies.
- **`--compromised`** kills the old credential as soon as the new one is
  stored, and accepts the outage.

### Rotation by the worker

The rotator's Lambda worker rotates machine keys and IAM access keys that
need no manual step (the rest stay on `rotate.py`). An access key is
created beside the old one, written to Doppler with its id, checked with
`sts get-caller-identity` once the services have redeployed, and the old
key deleted only then; a user that already has two keys is refused for a
person to sort out. A machine key is rotated with no 401 window: the API accepts a
machine's `<NAME>_API_KEY_PREVIOUS` beside its current key. A routine
rotation puts the new key in the previous slot and redeploys the API, then
makes it the current key with the old one in the previous slot and
redeploys again, so callers switch while both are accepted. Ask for one
with `POST /v1/secrets/rotations` on the production API (only production
has the rotator's queue), with `config` naming the Doppler config.

A daily sweep per config (14:00 UTC) does the rest:

- **Retires previous keys.** Once nothing has used a previous key for 24
  hours (the API's audit trail records which key proved each request), it
  is emptied in Doppler (never deleted: services' configs reference the
  slot; ADR-0005) and the API redeployed. Because the sweep runs
  once a day, a previous key is retired 24 to 48 hours after its last use.
  In dev the rotator cannot read the development API's audit trail, so a
  previous key is retired a day after its rotation. At seven days a key
  still in use is retired anyway, and the run report names the machine
  still on it.
- **Rotates the most overdue key**, one per config per day, on a day that
  retired nothing, once `ROTATOR_SWEEP_ROTATE` is `true` in Doppler prd.
  Until then it only reports what is due. A key mid-handover is not rotated again, and one whose
  last rotation failed is reported each day rather than retried. A key the
  services are not ready for is reported "not ready to rotate" and passed
  over for the next most overdue, so it cannot hold up the rest. That
  includes a machine key the API does not yet authenticate with the key
  Doppler holds (a new or renamed machine): it is rotated by a later sweep,
  once the API holds the key.
- **Asks for a task per provider with a manual secret due**, once
  `ROTATOR_SWEEP_TASKS` is `true` in Doppler prd. Until then it only reports
  which are due. A manual secret is due when it has never been recorded as
  rotated, its cadence has passed, or its last rotation was recorded as
  failed. When any is due, the one task (`ROT-`, tagged `person`) covers all
  of that provider's manual secrets in both configs (the inventory's
  `provider` field), so a person signs in to the provider's console once. It
  gives the `rotate.py rotate --provider <provider>` command, which rotates
  them all in one run, and the steps and the revoke of each, never a value;
  a value that arrives as a file goes in with `--value-file NAME=PATH`.
  Secrets of a provider share a due date from then on, because they rotate
  together: one rotated early is fine, none is rotated later than its
  cadence allows. Only manual secrets are grouped; machine keys, AWS access
  keys, generated and provider-api secrets rotate on their own. The sweep
  asks under a key naming the provider and the rotation it follows, whichever
  config's sweep asks, so a provider gets one task until it is rotated. A
  secret held outside Doppler belongs to prd. One run asks
  for at most `ROTATOR_SWEEP_TASK_LIMIT` tasks (default 3 when it is unset
  or not a whole number of at least 1): the most overdue first (never
  rotated, then the oldest latest rotation), then the lowest tier, then by
  name. Every due provider beyond that is named in the run report as due but
  not yet asked. Asking again for a
  task that already exists creates nothing, so at most that many are open
  at once, and the next are asked for as those are rotated. When all of a
  provider's secrets were rotated together, its task is sent an update under
  `secret-rotation.provider.<provider>.` in the form below, with a line for
  each secret.
- **Sends each manual secret's new rotation to its incident task**, with
  `ROTATOR_SWEEP_TASKS` on: a rotation the API recorded (or wrote again,
  as when its old value is retired) in the last three days. It goes as an
  update under the key prefix
  `secret-rotation.<config>.<name>.` whose comment's first line is
  `Rotated <ISO timestamp>; verification <ok|failed|unchecked>` (for a
  failed rotation, a second line names the `failed-<date>` task that follows
  it), to Review. The task manager moves the secret's open task to Review
  only when the rotation is newer than the task, and posts a comment only
  once, so a rotation sent on two or three sweeps in a row changes nothing
  after the first; one or two sweeps that do not run lose nothing. An older
  rotation has reached its task and is not sent again. Updates sent are in
  the run report under "rotation update sent": sent to the task manager,
  which applies it only if the secret has an open rotation task (a secret
  first put in place with rotate.py has none, so nothing changes on the
  board); task-manager-cog's own run says what it did. One that is not sent is
  reported as an issue and sent again the next day, while it is still
  inside the three days.
- **Reports drift**, as `rotate.py check` does, in the run report.
- **Flags changes no rotation explains.** Doppler's secrets.update webhook
  tells the API which names changed (never values). Once a change is a day
  old, the sweep checks it against the record: a change to a secret is
  explained by a rotation of it minted from two hours before to five
  minutes after, and a change to its `_PREVIOUS` slot, key id or copies by
  its rotation in the eight days before. Anything else was changed outside
  this process: it is in the run report, and, with `ROTATOR_SWEEP_TASKS`
  on, one task asks you to record it with `rotate.py` or revert it.

A Railway service holds only the names its own Doppler config references,
so `api-kaianolevine-com` needs each `<NAME>_API_KEY_PREVIOUS` referenced
in its config for that environment before the worker can rotate the key
there. A previous slot is always present in the secrets project, empty
when no handover is under way (ADR-0005), so the reference can be added at
any time. Railway keeps no empty variable, though, so the slot only shows
on the service while it holds a key. The worker checks before it writes
anything that every service is there and holds the secret itself: a
rotation that fails that is reported as "not ready to rotate; nothing was
written". A missing previous-slot reference shows up later, when phase 1
times out waiting for the new key to reach the API. That rotation is
recorded as failed, with nothing written but an unused key in the slot.

## Adding a secret

Add the secret to `inventory.yaml` in the same change that adds it to
Doppler's `mini-app-polis-secrets`. `rotate.py check` exits non-zero
when a secret-looking name there is missing from the inventory. A setting
goes in `mini-app-polis-settings` instead, with no inventory entry.

Then reference it from whatever reads it: a name in the reader's own
Doppler config, `${mini-app-polis-secrets.<config>.NAME}`. The
ecosystem's Terraform for Doppler (in mini-app-polis/infra) declares which
names each reader takes. A Railway service also declares the name in its
`.railway/railway.ts`, or the next apply removes it. Until it is
referenced, the reader starts without the value, and a machine key logs
`[identity] <machine> has no <NAME>; it cannot authenticate` at startup.

Every entry says how it is switched off (`switch_off`: `how`, `step`,
`stops`, `limits`), and a unit test fails for one that does not. Take the step
from the provider's current documentation and link it in a comment above the
step; say in the step what the documentation does not confirm. Use `pause`
wherever the provider offers one, `delete` when it does not, and `replace`
when the old value stops only with a new one (a database password always).

### Switching a secret off

Some secrets are switched off with a command, the rest only by a click in the
provider's console, so in an incident someone has to be signed in there. By
the entry's `provider`:

- **A command:** the AWS keys (`aws iam update-access-key`), `google`
  (`gcloud`; its console cannot do it), `doppler`
  (`doppler configs tokens revoke`), and the `discord` webhooks (a `DELETE` to
  their own URL). Everything our own API accepts (the machine keys, the
  generated secrets) and the database passwords have no off switch:
  `rotate.py rotate --compromised` replaces them.
- **A click only:** `acoustid`, `anthropic`, `asana`, `brevo`, `clerk`,
  `cloudflare`, the `discord` bot token, `github`, `healthchecks`, `openai`,
  `railway` (its tokens), `sentry`, `spotify`, `stripe`,
  `swingstation`, `tidal` and `youcanbookme`. Some have an API that could do
  it, with a stronger credential than the fleet holds.
- **The worker:** `cloudflare-turnstile`, replaced as soon as it is reported.

## Compromise runbook

When one or a few secrets leak, report them with one command:

```sh
doppler run --project owner-session --config prd -- uv run scripts/rotate.py report BREVO_API_KEY --reason "pasted into a public gist"
```

It reports each secret in every config that holds it (add `--config dev` for
one), and prints for each whether the worker rotates it now or a task with the
exact steps is coming, with the command to run without waiting. A task says
the secret was reported and why, how to switch it off (the entry's
`switch_off`), what stops while it is off, the rotate command and what the
secret can do. Reporting again makes no second job or task. A name not in the
inventory or not held in the config is refused before anything is sent, and so
are the secrets rotator-cog itself needs; rotate those by hand with
`rotate.py rotate --compromised`. Never put a value in `--reason`.

A leaked secret should be off even when replacing it has to wait. Switch it
off, and prove it, with:

```sh
doppler run --project owner-session --config prd -- uv run scripts/rotate.py switch-off BREVO_API_KEY [--config dev]
```

1. The secret must be reported and not yet rotated (`report` above); anything
   else is refused.
2. It prints what stops working and the exact step (the entry's
   `switch_off`), and opens the provider's page. Do the step, then answer `y`.
3. It then tries the value against the provider, with the entry's `verify`
   under `doppler run` (the value is only ever an environment variable):
   - the provider answers 401 or 403: recorded as switched off and checked
     (`refused`). A check made with a provider's own tool (`aws`, `gcloud`)
     gives no such status, so its entry has a `refused` command instead, which
     passes only when the provider says the value is off;
   - the value still works: it says **STILL LIVE**, records nothing and exits
     non-zero; check the step and run it again;
   - no answer, a timeout, a 429 or a 5xx: reported as not checked, never as
     off, with what limits the damage from our side (the entry's `limits`, or
     that nothing does). Records nothing and exits non-zero; run it again
     once the provider answers;
   - the entry has no automatic check: recorded as switched off, not checked,
     on your word (`unchecked`).
4. A secret that can only be replaced (`how: replace`) is
   refused with its `rotate --compromised` command. Switching off is always
   your click or command; the worker never does it. It never counts as
   rotated: replace the value as usual afterwards.

`rotate.py list` shows reported secrets not yet rotated first, each with
whether it is switched off and how that was shown.

When a place that holds our secrets is breached, use the runbook below. The first use
was the Railway incident of 2026-10-21, in which environment variables
were read decrypted. Everything in Doppler was in Railway, so everything
in Doppler is treated as exposed.

Work tier by tier. Rotate each tier with
`rotate --railway-exposed --tier N --compromised --reason "..."`, once for
`--config prd` and once for `--config dev`.

0. **Secret store and source code first.** Rotate the Doppler tokens
   before anything else: whoever holds one reads every value in its config,
   including the ones rotated after it. The rotator's own two tokens reach
   the secrets project, so they come first. Revoke each GitHub token before re-minting it, then check that
   it is still needed at all. Re-mint the Railway tokens: Railway
   invalidated them, so the IaC applies and db-drill stay broken until
   this is done.
1. **Identity, data, infrastructure.** This covers the Clerk secret key,
   both Postgres passwords (`rotate.py pg-roles`, which has Railway regenerate the superuser; never a hand edit),
   the four AWS keys, the Google service-account keys, Brevo, and every
   machine key.
2. **Money and third parties.** This covers the model API keys, Asana,
   Spotify, Turnstile and the webhook secrets. Rotate the Spotify client
   secret and `DOPPLER_SPOTIFY_WRITE_TOKEN` (it can read the refresh token)
   before the refresh token, then use the re-auth link.
3. **Nuisance.** This covers the Discord webhook URLs and the Healthchecks
   ping URLs.

Then check for misuse, back to the start of the month before the
disclosure:

- **AWS:** CloudTrail events for the IAM users `evaluator-producer`,
  `db-backup-writer`, `db-backup-reader` and `db-poller`. For the reader,
  look for `GetObject` on the backup bucket in particular.
- **GitHub:** the audit log of both orgs (pushes, new deploy keys, new
  PATs, workflow changes), and the security log of each token's owner.
- **Clerk:** new sessions and API-created users in the wcs tenant.
- **Postgres:** unknown roles (`\du`) and connections from addresses that
  are not Railway's.
- **Model and email providers:** OpenAI, Anthropic and Brevo usage for
  spend and sends you did not make.
- **Doppler:** the activity log for reads by service tokens.
