# redborder-openbao

`rb_openbao` operates OpenBao on redborder managers: initialising, unlocking, importing and rotating secrets.
Services never call OpenBao themselves; the OpenBao agent writes their secrets into `/run` (memory).
`rb_openbao` never prints a secret except the unlock key: to the operator with `show-key`, and to the web UI through `internal key-peek`.

## Commands

| Command | When |
|---|---|
| `init` | Run by the installer on the first manager. Creates the unlock key and keeps it in memory until it is saved. |
| `show-key` | After an install: shows the unlock key once and asks to type it back to confirm it was saved. |
| `unseal` | After a manager restarts: unlocks it with the unlock key. Also used once to join a new manager. |
| `rotate --all` | Gives the Redis, PostgreSQL, webui and S3 passwords new random values on the whole cluster. |
| `rotate vrrp` | Gives the VRRP password a new value; virtual IPs move between managers for about a minute. |
| `recover` | The unlock key was lost while OpenBao is still unlocked: creates a new key and keeps every secret. |
| `scan` | Searches the disk for any secret value stored in OpenBao. |
| `setup` | After an upgrade: applies new policies and generated passwords. Asks for the unlock key. |
| `import` | Writes secrets (a JSON object on stdin) into OpenBao; used by the migration scripts. |

`rb_openbao` without arguments lists these commands. The webui, Chef and `rb_openbao` itself call further steps
as `rb_openbao internal <step>`; they are not meant to be run by hand, except where an error message says so.

## Password rotation

`rb_openbao rotate --all` runs on the manager that holds the PostgreSQL primary. It refuses to start while a
manager is locked or a service it changes is down. During a rotation, services restart with the new values
within about a minute; webui users are logged out. If a step fails, the old value stays in use and the command
says what to fix.

Not rotated by `rotate`; change them in a maintenance window: TLS private keys, the Chef client keys and the
data bag key.

## Adding a service

A new service gets its secrets from OpenBao through its cookbook: `openbao_secret_file` with `OpenBao.ref(...)`
(see cookbook-openbao). What `rb_openbao` needs depends on whether the secret should be rotated:

| The service needs | Add | Code in rb_openbao |
|---|---|---|
| A secret, not rotated | Nothing here | None |
| A secret only it uses, such as a signing key | Its KV path to `rotatable` in `cmd/rb_openbao/rotate.go`; the value must be in a field named `secret` | One line |
| Its own PostgreSQL user | Its KV path and role to `PgRoles` in `internal/bao/postgresql.go`, and the path to `rotatable` | Two lines |
| It checks a password that other services use, like Redis or SeaweedFS | A `Rotation` in `internal/bao`: apply the new password on the server, undo it on failure, drop the old one | A new file |

After a rotation the agent renders the new value and restarts the units of the `openbao_secret_file`.

## Upgrades

- `dnf update` does not restart OpenBao, because a restart locks the manager. A new OpenBao version takes effect
  after a restart: restart one manager at a time and unlock it. With three or more managers the cluster keeps
  running meanwhile.
- A manager that reboots during an upgrade comes back locked: unlock it in the webui or with `rb_openbao unseal`.
  Do not reboot managers unattended in an upgrade playbook.
- The upgrade that introduces OpenBao: after `dnf update` and `rb_upload_cookbooks.sh`, run
  `rb_openbao_migrate.rb` on the leader before any chef-client run.

## Packaging

The `redborder-openbao` RPM also ships the official OpenBao binary (`/usr/bin/bao`), its systemd unit and the
`openbao` user. The release tarball is downloaded by `packaging/rpm/Makefile` and checked against `bao_sha256` in
the spec. cookbook-openbao writes the configuration.

To upgrade OpenBao: set `BAO_VERSION` in `packaging/rpm/Makefile` and `bao_version` + `bao_sha256` (from the
release's `checksums.txt`) in `packaging/rpm/redborder-openbao.spec`, then build and release.

## Tests

`make test` with the `bao` binary in `PATH`: the tests run against a real OpenBao server.
