# docker-compose-traps

A compose file looks like a friendly description of a stack,
and most of the damage is done by defaults nobody wrote
down. Somebody added `ports: ["5432:5432"]` so they could
connect to Postgres from their laptop. That does not mean
"Postgres on my laptop", it means Postgres on every
interface the host has, and on a cloud VM one of those
interfaces is the public internet, where scanners find an
open 5432 within the hour. Somebody else wrote
`depends_on: [db]` and expected the app to wait for the
database. It waits for the database *container* to start,
which is not the same thing as Postgres accepting
connections, so the app crashes on boot, restarts, and
everyone learns to ignore the first minute of logs. A
third stack ran `image: postgres` with no tag, which is
`postgres:latest` spelled politely, and a routine
`docker compose up` after a host reboot pulled a new major
version that refused the old data directory. The database
password was typed straight into `environment:`, where it
lives in git history forever and in `docker inspect`
output for anyone who can talk to the daemon.

The quieter versions are everywhere once you look.
`restart: no` without quotes is not the string "no" to a
YAML 1.1 parser, it is the boolean false, and the Compose
documentation has a specific warning about it because it
has bitten everyone. `expose: ["9000"]` publishes nothing
to the host; it is documentation with extra steps, and
localhost will refuse the connection. A merge key
(`<<: *defaults`) looks like it merges your `environment`
into the anchored one, but YAML merges are shallow, so
your copy replaces the anchored one wholesale and every
variable that only existed in the anchor silently
disappears. `command: sh -c "python app.py"` makes the
shell PID 1, so `docker compose down` sends SIGTERM to the
shell instead of the app and shutdown hangs until the
grace period kills it. `version: "3.8"` at the top does
nothing at all anymore except print a warning on every
command. And `privileged: true` and a bind mount of
`/var/run/docker.sock` are each one line long and each
hand the container the host.

docker-compose-traps reads the YAML line by line, tracking
indentation, mappings, sequences, flow collections, block
scalars, anchors and merge keys (comments are handled, and
quoted strings are not mistaken for structure), and flags
the shapes that produce those bugs, explaining in plain
English what Compose and Docker actually do with the
configuration and what to write instead: bind the port to
127.0.0.1, gate on `condition: service_healthy`, pin the
image, guard the secret with `${VAR:?}`, quote the
`restart: "no"`. Point it at files, a directory, or stdin.
Standard-library Python 3.9+, no dependencies, and in
particular no PyYAML: the scanner is indentation-aware and
deliberately narrow, which the limitations below are
honest about.

This complements hadolint, `docker compose config`
validation and the general-purpose scanners (Checkov,
trivy); it does not replace them. Hadolint reads the
Dockerfile, not the compose file. Compose's own validation
checks that the file is well-formed, not that it is wise,
and it accepts nearly everything in the rule list below
without a murmur. The big scanners parse properly and
carry policy libraries mapped to compliance frameworks. If
you can run them, run them. What this gives you is a
zero-install pass that runs anywhere Python runs, with no
downloads and no configuration, that puts the security
traps and the correctness traps in one list: the published
database port and the docker.sock mount next to the
unquoted `restart: no`, the duplicate YAML key, the
`expose` that publishes nothing, the shallow merge key.
Detection is shape-based and per-file, so a value that
arrives through variable interpolation, an override file,
`extends` into another file, or an env file can be missed,
and a safeguard defined in a sibling file is not seen. A
port bound to 127.0.0.1, a digest-pinned image, a secret
behind `${VAR:?}` and a healthcheck-gated `depends_on`
are left alone, because all of those are fine.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/docker-compose-traps
docker-compose-traps docker-compose.yml
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/docker-compose-traps
cd docker-compose-traps
python3 -m docker_compose_traps docker-compose.yml
```

## What it looks like

There's a deliberately trap-laden stack in `examples/`.
Checking it (output trimmed) gives:

```console
$ docker-compose-traps examples/docker-compose.yml
...
examples/docker-compose.yml:47:7: warning DC019 depends-on-waits-for-start-only: service 'web' depends on 'db' without condition: service_healthy: depends_on waits for the container process to start, not for db to accept connections, so 'web' can crash on boot racing a database that is still initializing. 'db' already defines a healthcheck; gate on it
...
examples/docker-compose.yml:70:7: warning DC017 database-port-published: service 'db' publishes container port 5432 (PostgreSQL) on host port 5432: published ports bind all host interfaces by default, so on any host with a public address this is reachable from the internet and will be found by scanners, with only the service's own password in the way. Other services reach it over the compose network without any published port; for local debugging bind 127.0.0.1:5432:5432
...
examples/docker-compose.yml:85:5: warning DC027 unquoted-restart-no: restart: no on service 'cache' is unquoted, so YAML reads it as the boolean false, not the string "no" Compose expects; the Compose documentation calls this out specifically because it has bitten everyone. Quote it: restart: "no"
...
docker-compose-traps: 1 file(s), 11 error(s), 30 warning(s), 22 info
```

The example triggers 50 of the 54 rules. The four it does
not are the ones that would make the file unreadable as a
stack: no `services:` structure at all, tab indentation, a
duplicate key, and a `depends_on` cycle.

## Usage

```bash
docker-compose-traps docker-compose.yml   # one file
docker-compose-traps compose.yml compose.override.yml
docker-compose-traps .                    # a directory, recursively
docker-compose-traps - < docker-compose.yml   # stdin
docker-compose-traps --json docker-compose.yml
docker-compose-traps --format json docker-compose.yml   # same thing
docker-compose-traps --min-severity warning .   # drop the info findings
docker-compose-traps --min-severity error .     # only the security landmines
docker-compose-traps --select DC005,DC010,DC017 docker-compose.yml
docker-compose-traps --ignore DC014,DC046 docker-compose.yml
docker-compose-traps --list-rules
```

Findings print as `file:line:col: severity CODE rule-id:
explanation`, followed by a one-line summary. Rule codes
(`DC017` and friends) are stable, so a CI baseline can key
on them even if a message is reworded later. Exit codes: 0
if everything is clean (info findings don't count), 1 if
any warning or error trap was found, 2 for usage problems
and unreadable files. `--min-severity`, `--select` and
`--ignore` filter findings before counting, so filtered-out
findings do not affect the exit code either;
`--min-severity error` in CI and the full run locally is a
reasonable split. Directory scans pick up
`docker-compose*.yml`, `docker-compose*.yaml`,
`compose*.yml` and `compose*.yaml` recursively, skipping
`.git`, `__pycache__`, `venv`/`.venv` and friends. A file
named explicitly is scanned whatever it is called.

There is also a small library API if you want findings in
your own tooling:

```python
from docker_compose_traps import scan_text, scan_file, RULES

for finding in scan_file("docker-compose.yml"):
    print(finding.code, finding.severity, finding.message)
```

## What it checks

| Code | Rule | Severity | What it catches |
| --- | --- | --- | --- |
| `DC001` | `invalid-compose-structure` | error | No `services:` mapping, a service that is not a mapping, or a service with neither `image:` nor `build:`: Compose has nothing to run |
| `DC002` | `tab-indentation` | error | Tab indentation: YAML forbids tabs for indentation and Compose rejects the file with a parser error that points at the wrong place |
| `DC003` | `duplicate-key` | error | The same key twice in one mapping: strict parsers including Compose's reject it, lenient ones silently keep one value, so the effective config depends on the tool |
| `DC004` | `obsolete-version-key` | warning | Top-level `version:` is obsolete: current Compose ignores it and warns on every command. Delete it |
| `DC005` | `privileged-container` | error | `privileged: true`: every capability, all host devices, no meaningful confinement; root on the host with one extra step |
| `DC006` | `host-network-mode` | error | `network_mode: host`: shares the host network namespace, `ports:` is ignored, every opened port is a host port |
| `DC007` | `host-namespace` | error | `pid`/`ipc`/`cgroupns`/`userns_mode: host`: that slice of container isolation is switched off |
| `DC008` | `dangerous-cap-add` | warning | Dangerous `cap_add` (`ALL` and `SYS_ADMIN` are errors; `NET_ADMIN`, `NET_RAW`, `SYS_PTRACE` and friends are warnings): capabilities are the pieces root is made of |
| `DC009` | `unconfined-security-opt` | error | `security_opt` with `seccomp=unconfined`, `apparmor=unconfined` or `label:disable`: the syscall/path fence is removed instead of adjusted |
| `DC010` | `docker-socket-mount` | error | Mounting `/var/run/docker.sock`: write access to that socket is root on the host, for this service and anything that compromises it |
| `DC011` | `sensitive-host-mount` | error | Bind-mounting `/`, `/etc`, `/root`, a home directory, `/var/lib/docker` and similar host territory (error read-write, warning read-only) |
| `DC012` | `host-devices-access` | error | Mapping the whole of `/dev`, or `device_cgroup_rules` allowing all devices: host disks and device nodes within reach |
| `DC013` | `unpinned-image-tag` | warning | Image untagged, tagged `:latest`, or defaulting to `latest` through interpolation: every pull can bring a different major version |
| `DC014` | `image-not-digest-pinned` | info | Image pinned to a tag but not a digest (info): tags are mutable and can be re-pushed under you |
| `DC015` | `hardcoded-secret-environment` | error | A literal password/secret/token in `environment:`: in git history forever and in `docker inspect` output. Source it with `${VAR:?}` or a compose secret and rotate it |
| `DC016` | `secret-in-build-args` | warning | A secret-looking build arg: build args are baked into image history/config metadata for anyone who can pull the image. Use a BuildKit secret mount |
| `DC017` | `database-port-published` | warning | Publishing a database/queue/daemon container port (5432, 3306, 6379, 27017, 9200, 2375, ...) without a loopback bind: reachable from the internet on any host with a public address. The Docker daemon ports are errors |
| `DC018` | `all-interfaces-port-bind` | warning | A port bound to `0.0.0.0` or `[::]` explicitly: every interface the host has, not just localhost |
| `DC019` | `depends-on-waits-for-start-only` | warning | `depends_on` without `condition: service_healthy` where the target has a healthcheck or is a database: startup waits for the container process, not for connections to be accepted |
| `DC020` | `healthcheck-condition-without-healthcheck` | warning | `condition: service_healthy` on a service with no healthcheck: there is no test that can ever report healthy |
| `DC021` | `database-without-healthcheck` | info | A database/queue-looking service with no healthcheck (info): dependents can only race its initialization |
| `DC022` | `hardcoded-container-name` | warning | Hardcoded `container_name:`: the service can never scale past one replica and collides with any second checkout of the project |
| `DC023` | `deprecated-links` | warning | `links:`: deprecated, behaves differently from DNS service discovery, and unnecessary on a shared network |
| `DC024` | `expose-does-not-publish` | info | `expose:` with no `ports:` (info): expose publishes nothing to the host, so localhost refuses the connection |
| `DC025` | `root-user` | warning | `user: root` / `user: "0"`: escapes and bind-mount writes land as host uid 0 |
| `DC026` | `shell-form-command` | warning | `command`/`entrypoint` through `sh -c`: the shell is PID 1, so SIGTERM never reaches the app and zombies are not reaped. Use exec form or `init: true` |
| `DC027` | `unquoted-restart-no` | warning | Unquoted `restart: no` (or `off`/`false`): YAML reads it as the boolean false, not the string Compose expects. Quote it |
| `DC028` | `restart-on-failure-unbounded` | info | `restart: on-failure` with no retry cap (info): a crash-on-boot container restarts forever and hides the failure |
| `DC029` | `missing-restart-policy` | info | A service that publishes ports but sets no restart policy (info): it stays down after a host reboot until a user notices |
| `DC030` | `secret-interpolation-default` | warning | A secret interpolated with a default (`${VAR:-}` or `${VAR:-changeme}`): the stack starts with an empty or repo-known credential instead of failing |
| `DC031` | `secret-interpolation-unguarded` | warning | A secret interpolated with no guard (`${VAR}`): unset means Compose substitutes an empty string and the service starts with a blank credential. Use `${VAR:?}` |
| `DC032` | `boolean-environment-value` | warning | Unquoted `yes`/`no`/`on`/`off` environment values: YAML reads them as booleans, so the container receives `true`/`false` (the country-code-NO trap) |
| `DC033` | `logging-without-rotation` | info | No log rotation configured (info): unless the daemon says otherwise, the default json-file driver appends forever and eventually fills the host disk |
| `DC034` | `logging-driver-none` | warning | `logging: driver: none`: output is discarded, so the 3 a.m. crash leaves no log to read |
| `DC035` | `deprecated-resource-keys` | warning | Deprecated v2 resource keys (`mem_limit`, `cpu_shares`, `cpuset`, ...): translated where honored at all, silently ignored elsewhere. Use `deploy.resources` |
| `DC036` | `swarm-only-deploy-options` | warning | Swarm-only `deploy` options (`placement`, `update_config`, `endpoint_mode`, ...): plain `docker compose` ignores them, so the described behavior is not happening |
| `DC037` | `static-ip-without-subnet` | warning | A static `ipv4_address`/`ipv6_address` on a network with no `ipam` subnet: Compose picks the subnet itself, so the address can fall outside it or collide |
| `DC038` | `pull-policy-always` | info | `pull_policy: always` (info): every `up` hits the registry and takes whatever the tag points at now; deploys stop being reproducible |
| `DC039` | `extends-merge-semantics` | info | `extends:` (info): multi-value options merge and concatenate, `depends_on`/`container_name` are not inherited, and the effective service is the union of two files |
| `DC040` | `underscore-service-name` | info | Underscore in a service name (info): it becomes a DNS name, and underscores are invalid in hostnames, so some clients reject it and others do not |
| `DC041` | `duplicate-published-port` | error | The same host port published twice (wildcard binds conflict with loopback binds too): the second bind fails at startup |
| `DC042` | `wide-port-range` | warning | A published port range wider than 100 ports: a wide hole in the host's firewall story and a collision magnet |
| `DC043` | `unquoted-port-mapping` | info | Unquoted port mapping with both sides under 60, like `22:22` (info): YAML 1.1 parsers read it as a sexagesimal number. Quote port mappings |
| `DC044` | `secret-file-on-disk` | info | A top-level `secrets:`/`configs:` entry read from a `file:` on disk (info): one careless `git add` from being committed next to the compose file |
| `DC045` | `short-stop-grace-period` | warning | A database with `stop_grace_period` under 10s: SIGKILL mid-checkpoint, log replay at best |
| `DC046` | `read-only-rootfs-not-set` | info | No `read_only: true` (info): the root filesystem is writable, so a compromised process can drop binaries and persist in the container |
| `DC047` | `volumes-from` | warning | `volumes_from:`: inherits another container's mounts wholesale, including ones added later, and ties lifecycles together |
| `DC048` | `depends-on-cycle` | error | A `depends_on` cycle: Compose refuses to start a cyclic stack |
| `DC049` | `network-mode-ports-ignored` | warning | `network_mode: service:...` together with `ports:`: publishing belongs to the namespace owner, so these mappings are ignored |
| `DC050` | `healthcheck-disabled` | warning | A healthcheck disabled with `test: ["NONE"]` or `disable: true`: `service_healthy` dependents have nothing to wait for |
| `DC051` | `tls-verification-disabled` | warning | TLS verification switched off (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY=1`, `--insecure`, `--api.insecure=true`): any machine in the middle can read the traffic |
| `DC052` | `merge-key-shallow-merge` | warning | A YAML merge key `<<:` where the service also defines `environment`/`ports`/`volumes`/... that the anchor defines: merges are shallow, so the service's copy replaces the anchored one wholesale and entries silently disappear |
| `DC053` | `dangerous-sysctl` | warning | A dangerous sysctl (`net.ipv4.ip_forward=1`, `rp_filter=0`, `kernel.*`): the container becomes a router or weakens spoofing defenses |
| `DC054` | `stdin-open-tty` | info | Both `stdin_open` and `tty` (info): the keep-an-idle-container-alive pattern, usually a shell that leaked into the deployed stack |

## What it is not

It is not a Compose validator, a style guide, or a
substitute for hadolint, Checkov or trivy on a repository
that can support them. It will not tell you whether your
service boundaries are sensible, whether your healthcheck
interval is tuned, or whether your naming convention is
consistent. `docker compose config` owns the
well-formedness ground. It also does not evaluate
anything: an image tag that arrives through `${TAG}` is
only as pinned as the variable, and this tool cannot see
the value. What it catches is the trap that is written
down in the file, in the shape people actually write it,
including the defaults that only bite when nobody writes
anything at all.

A few shapes that look suspicious and are deliberately
left alone:

- A database port bound to 127.0.0.1. That is the fix for
  local debugging, not the trap.
- `depends_on` in short form on a plain service with no
  healthcheck. Ordering against a process start is
  sometimes all you need; the warning is for databases and
  for healthchecks that exist but are not waited on.
- A plain string `command: python app.py`. Compose splits
  it into words itself; no shell is involved. Only an
  explicit `sh -c` is flagged.
- `deploy.replicas`. Current Compose honors it outside
  Swarm; only the genuinely Swarm-only deploy options are
  flagged.
- Secrets passed through by name (`- API_KEY` in list
  form, `POSTGRES_PASSWORD_FILE`, a top-level secret
  sourced from the environment). The value still has to
  come from somewhere, but it is not in this file.
- Specific devices (`/dev/kvm`), specific `/etc`
  subdirectories mounted read-only, and `cpus:` limits.
  Narrow grants are the point.

## Limitations

Honest ones, so you know where the edges are:

- There is no YAML parser. The scanner tracks indentation
  line by line and recovers the structure of
  conventionally formatted compose files: block mappings
  and sequences, one-line flow collections, block scalars,
  anchors, aliases and merge keys. Deeply nested flow
  style spanning many lines, exotic YAML tags, and plain
  scalars wrapped across lines in unusual places can be
  misread or missed. Comments are handled, so a trap
  mentioned in a comment is not flagged.
- Detection is per-file and shape-based. It does not
  resolve variable interpolation (beyond spotting
  `${VAR:-latest}` and unguarded secret interpolation),
  merge override files, follow `extends` into other
  files, or read env files. A healthcheck defined in
  `docker-compose.override.yml` does not silence the
  missing-healthcheck info for the base file, and a
  `privileged: true` that arrives through an anchor in
  another file is not seen. Anchors and merge keys within
  the same file are resolved.
- Several checks are deliberately narrow to keep false
  positives down. The database-port check knows a fixed
  list of container ports and stays quiet on loopback
  binds. The hardcoded-secret check matches known
  secret-looking names, not entropy, so a secret in a
  creatively named variable will slip through. The
  missing-healthcheck info only fires on services that
  look like databases or queues by image or name.
- Info findings (no digest pin, no log rotation, no
  `read_only`, an underscore in a service name, and
  friends) are heuristics about surprise and cost, not
  bugs: a dev stack without log rotation is sometimes
  deliberate. They do not affect the exit code, and
  `--min-severity warning` drops them.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable `DC` code (take the
next free number; codes are never reused), and a message
that explains the actual behavior, what Compose or Docker
does with this configuration, plus the fix. Rules that
would fire on loopback binds, digest-pinned images,
guarded secret interpolation or healthcheck-gated
`depends_on` will be asked to narrow themselves by shape
first; keeping false positives low is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
# or, if you have pytest:
python3 -m pytest tests/
```

The test suite has 214 tests: at least one positive and
one negative case per rule, plus parser-shape tests (flow
collections, anchors, merge keys, block scalars, comments)
and CLI tests for JSON output, stdin, `--select`,
`--ignore`, `--list-rules`, `--min-severity`, exit codes
and directory scans.

MIT licensed.
