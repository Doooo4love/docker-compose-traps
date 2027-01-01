"""Scan Docker Compose files for traps that nothing complains about.

A compose file looks like a friendly description of a stack,
and most of the damage is done by defaults nobody wrote
down. ``ports: ["5432:5432"]`` does not mean "Postgres on my
laptop", it means Postgres on every interface the host has,
which on a cloud VM is the public internet. ``depends_on``
does not wait for the database to accept connections, it
waits for the container process to start, so the app crashes
on boot, restarts, and everyone learns to ignore the first
minute of logs. ``image: postgres`` and ``image:
postgres:latest`` are the same sentence, and it means
"whatever major version is current on the day somebody
recreates this", which is how a routine ``docker compose up``
becomes an unplanned database upgrade with an incompatible
data directory. A password typed into ``environment:`` is in
git history forever and in ``docker inspect`` output for
anyone who can talk to the daemon. ``privileged: true`` and
a bind mount of ``/var/run/docker.sock`` are both one line
long and both hand the container the host. ``restart: no``
without quotes is not the string "no" to a YAML 1.1 parser,
it is the boolean false. None of these make the file
invalid. ``docker compose config`` accepts nearly all of
them without a murmur.

docker-compose-traps reads the YAML line by line, tracking
indentation, mappings, sequences, flow collections, block
scalars, anchors and merge keys (comments are handled, and
quoted strings are not mistaken for structure), and flags
the shapes that produce those bugs, explaining in plain
English what Compose and Docker actually do with the
configuration and what to write instead: bind the port to
127.0.0.1, wait on ``condition: service_healthy``, pin the
image, source the secret from the environment with a
``${VAR:?}`` guard, drop the capability instead of adding
all of them. Point it at files, a directory, or stdin.
Standard-library Python 3.9+, no dependencies, and in
particular no PyYAML: the scanner is indentation-aware and
deliberately narrow, which the limitations in the README
are honest about.

It complements hadolint, ``docker compose config``
validation and the general-purpose scanners (Checkov,
trivy); it does not replace them. Hadolint reads the
Dockerfile, not the compose file. Compose's own validation
checks that the file is well-formed, not that it is wise.
The big scanners parse properly and carry policy libraries.
What this gives you is a zero-install pass that runs
anywhere Python runs, with no downloads and no
configuration, that puts the security traps and the
correctness traps in one list: the published database port
and the docker.sock mount next to the unquoted
``restart: no``, the duplicate YAML key, the ``expose`` that
publishes nothing, the merge key that replaces your
``environment`` instead of merging it. Detection is
shape-based and per-file, so a value that arrives through
variable interpolation, an override file
(``docker-compose.override.yml``), ``extends`` into another
file, or an env file can be missed, and a safeguard defined
in a sibling file is not seen. A port bound to 127.0.0.1, a
digest-pinned image, a secret behind ``${VAR:?}`` and a
healthcheck-gated ``depends_on`` are left alone, because
all of those are fine.
"""

import argparse
import json
import os
import re
import sys
from typing import NamedTuple

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}

# Stable rule codes. The slug is the human-readable name; the
# code never changes once shipped, so CI baselines can key
# on it.
RULES = {
    "DC001": "invalid-compose-structure",
    "DC002": "tab-indentation",
    "DC003": "duplicate-key",
    "DC004": "obsolete-version-key",
    "DC005": "privileged-container",
    "DC006": "host-network-mode",
    "DC007": "host-namespace",
    "DC008": "dangerous-cap-add",
    "DC009": "unconfined-security-opt",
    "DC010": "docker-socket-mount",
    "DC011": "sensitive-host-mount",
    "DC012": "host-devices-access",
    "DC013": "unpinned-image-tag",
    "DC014": "image-not-digest-pinned",
    "DC015": "hardcoded-secret-environment",
    "DC016": "secret-in-build-args",
    "DC017": "database-port-published",
    "DC018": "all-interfaces-port-bind",
    "DC019": "depends-on-waits-for-start-only",
    "DC020": "healthcheck-condition-without-healthcheck",
    "DC021": "database-without-healthcheck",
    "DC022": "hardcoded-container-name",
    "DC023": "deprecated-links",
    "DC024": "expose-does-not-publish",
    "DC025": "root-user",
    "DC026": "shell-form-command",
    "DC027": "unquoted-restart-no",
    "DC028": "restart-on-failure-unbounded",
    "DC029": "missing-restart-policy",
    "DC030": "secret-interpolation-default",
    "DC031": "secret-interpolation-unguarded",
    "DC032": "boolean-environment-value",
    "DC033": "logging-without-rotation",
    "DC034": "logging-driver-none",
    "DC035": "deprecated-resource-keys",
    "DC036": "swarm-only-deploy-options",
    "DC037": "static-ip-without-subnet",
    "DC038": "pull-policy-always",
    "DC039": "extends-merge-semantics",
    "DC040": "underscore-service-name",
    "DC041": "duplicate-published-port",
    "DC042": "wide-port-range",
    "DC043": "unquoted-port-mapping",
    "DC044": "secret-file-on-disk",
    "DC045": "short-stop-grace-period",
    "DC046": "read-only-rootfs-not-set",
    "DC047": "volumes-from",
    "DC048": "depends-on-cycle",
    "DC049": "network-mode-ports-ignored",
    "DC050": "healthcheck-disabled",
    "DC051": "tls-verification-disabled",
    "DC052": "merge-key-shallow-merge",
    "DC053": "dangerous-sysctl",
    "DC054": "stdin-open-tty",
}

SEVERITIES = {
    "DC001": "error", "DC002": "error", "DC003": "error",
    "DC004": "warning", "DC005": "error", "DC006": "error",
    "DC007": "error", "DC008": "warning", "DC009": "error",
    "DC010": "error", "DC011": "error", "DC012": "error",
    "DC013": "warning", "DC014": "info", "DC015": "error",
    "DC016": "warning", "DC017": "warning", "DC018": "warning",
    "DC019": "warning", "DC020": "warning", "DC021": "info",
    "DC022": "warning", "DC023": "warning", "DC024": "info",
    "DC025": "warning", "DC026": "warning", "DC027": "warning",
    "DC028": "info", "DC029": "info", "DC030": "warning",
    "DC031": "warning", "DC032": "warning", "DC033": "info",
    "DC034": "warning", "DC035": "warning", "DC036": "warning",
    "DC037": "warning", "DC038": "info", "DC039": "info",
    "DC040": "info", "DC041": "error", "DC042": "warning",
    "DC043": "info", "DC044": "info", "DC045": "warning",
    "DC046": "info", "DC047": "warning", "DC048": "error",
    "DC049": "warning", "DC050": "warning", "DC051": "warning",
    "DC052": "warning", "DC053": "warning", "DC054": "info",
}

SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".eggs", "dist", "build"}

# Container ports that are a database, a queue, a search
# engine or the Docker daemon itself. Publishing one of
# these to the host is the classic "it was only meant for
# local debugging" exposure.
DATABASE_PORTS = {
    1433: "SQL Server", 1521: "Oracle", 2375: "the Docker "
    "daemon API (plain HTTP, no authentication)",
    2376: "the Docker daemon API", 3306: "MySQL/MariaDB",
    5432: "PostgreSQL", 5672: "RabbitMQ (AMQP)",
    5984: "CouchDB", 6379: "Redis", 7474: "Neo4j",
    7687: "Neo4j (Bolt)", 8086: "InfluxDB",
    9042: "Cassandra", 9092: "Kafka",
    9200: "Elasticsearch/OpenSearch", 9300: "Elasticsearch "
    "transport", 11211: "Memcached",
    15672: "the RabbitMQ management UI", 27017: "MongoDB",
}

# Image or service names that mark a service as stateful
# infrastructure, for the healthcheck and shutdown checks.
DATABASE_WORDS = (
    "postgres", "mysql", "mariadb", "redis", "mongo",
    "elasticsearch", "opensearch", "rabbitmq", "kafka",
    "cassandra", "couchdb", "memcached", "mssql",
    "sqlserver", "clickhouse", "neo4j", "influxdb",
    "zookeeper", "etcd", "consul", "vault", "minio",
    "nats", "pulsar", "arangodb", "rethinkdb",
)

SECRET_NAME_RE = re.compile(
    r"(password|passwd|secret|api_?key|access_?key|"
    r"private_?key|auth_?token|access_?token|client_secret|"
    r"credential|(^|_)token(_|$)|(^|_)pwd(_|$))",
    re.I)
WEAK_SECRET_VALUES = {
    "password", "passwd", "changeme", "change-me", "admin",
    "root", "postgres", "mysql", "secret", "example",
    "test", "123456", "12345678", "letmein", "default",
    "docker", "compose", "your-password", "password123",
}
DANGEROUS_CAPS = {
    "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_MODULE",
    "SYS_RAWIO", "SYS_PTRACE", "DAC_READ_SEARCH",
    "DAC_OVERRIDE", "SYS_TIME", "SYS_BOOT", "NET_RAW",
    "AUDIT_CONTROL", "MAC_ADMIN", "SYSLOG",
}
DEPRECATED_KEYS = {
    "mem_limit", "memswap_limit", "mem_swappiness",
    "mem_reservation", "kernel_memory", "cpu_shares",
    "cpu_quota", "cpu_period", "cpu_rt_period",
    "cpu_rt_runtime", "cpuset", "blkio_config",
    "volume_driver", "net", "cpu_count", "cpu_percent",
}
SWARM_ONLY_DEPLOY_KEYS = {
    "placement", "update_config", "rollback_config",
    "endpoint_mode", "mode", "labels",
}
# Logging drivers that ship logs off the host (or discard
# them); the local json-file rotation trap does not apply.
NONLOCAL_LOG_DRIVERS = {
    "none", "journald", "syslog", "fluentd", "gelf",
    "awslogs", "gcplogs", "splunk", "logentries",
    "etwlogs",
}
SENSITIVE_MOUNT_SOURCES = {
    "/", "/etc", "/root", "/home", "~", "$HOME", "${HOME}",
    "/var/lib/docker", "/proc", "/sys", "/dev", "/boot",
    "/usr", "/var/run", "/run",
}
KEY_RE = re.compile(
    r"^(\"[^\"]+\"|'[^']+'|[^:\s#][^:]*?):(?:[ \t]+(.*))?$")
ANCHOR_RE = re.compile(r"^&([A-Za-z0-9_-]+)(?:[ \t]+(.*))?$")
ALIAS_RE = re.compile(r"^\*([A-Za-z0-9_-]+)$")
INTERPOLATION_RE = re.compile(r"\$\{([^}]*)\}")


class Finding(NamedTuple):
    file: str
    line: int
    col: int
    severity: str  # "error", "warning" or "info"
    code: str       # stable code, e.g. "DC017"
    rule: str       # slug, e.g. "database-port-published"
    message: str

    def __str__(self):
        return "%s:%d:%d: %s %s %s: %s" % (
            self.file, self.line, self.col, self.severity,
            self.code, self.rule, self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "col": self.col, "severity": self.severity,
                "code": self.code, "rule": self.rule,
                "message": self.message}


def _unquote(text):
    """(value, quoted) for a YAML scalar token."""
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        body = text[1:-1]
        body = body.replace('\\"', '"').replace("\\\\", "\\")
        body = body.replace("\\n", "\n").replace("\\t", "\t")
        return body, True
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'"), True
    return text, False


def _strip_comment(raw):
    """Drop a trailing ``# comment`` outside quotes."""
    in_single = in_double = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        elif ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (i == 0 or raw[i - 1] in " \t"):
            return raw[:i].rstrip()
        i += 1
    return raw.rstrip()


class _Line(object):
    __slots__ = ("no", "indent", "content")

    def __init__(self, no, indent, content):
        self.no = no
        self.indent = indent
        self.content = content


class _Parser(object):
    """Indentation-aware parser for the compose YAML subset.

    Produces plain dicts/lists/strings/None plus a metadata
    table keyed by path tuple: (line, col, raw, quoted).
    Anchors are resolved to the anchored object and merge
    keys are applied shallowly, the way YAML defines them,
    because one of the checks is precisely that the merge
    is shallow. Duplicate keys, tab indentation and merge
    events are recorded for the scanner to report.
    """

    def __init__(self, text):
        self.lines = []
        self.meta = {}
        self.anchors = {}
        self.duplicates = []   # (path, key, line, first_line)
        self.tabs = []         # line numbers
        self.merges = []       # (path, line, anchor_keys, siblings)
        for idx, raw in enumerate(text.splitlines()):
            no = idx + 1
            stripped = raw.lstrip(" \t")
            leading = raw[:len(raw) - len(stripped)]
            if "\t" in leading and stripped:
                self.tabs.append(no)
            indent = sum(2 if ch == "\t" else 1
                         for ch in leading)
            content = _strip_comment(stripped)
            if not content or content in ("---", "..."):
                continue
            self.lines.append(_Line(no, indent, content))

    def parse(self):
        if not self.lines:
            return None
        value, _ = self._block(0, self.lines[0].indent, ())
        return value

    # -- structure -------------------------------------------------
    def _block(self, i, indent, path):
        line = self.lines[i]
        if line.content == "-" or \
                line.content.startswith("- "):
            return self._list(i, indent, path)
        if KEY_RE.match(line.content):
            return self._mapping(i, indent, path)
        value, quoted = _unquote(line.content)
        self.meta[path] = (line.no, indent + 1,
                           line.content, quoted)
        return value, i + 1

    def _mapping(self, i, indent, path):
        result = {}
        seen = {}
        merges = []
        while i < len(self.lines):
            line = self.lines[i]
            if line.indent != indent or \
                    line.content == "-" or \
                    line.content.startswith("- "):
                break
            match = KEY_RE.match(line.content)
            if not match:
                break
            key, _ = _unquote(match.group(1).strip())
            rest = (match.group(2) or "").strip()
            if key in seen:
                self.duplicates.append(
                    (path, key, line.no, seen[key]))
            else:
                seen[key] = line.no
            value, i, quoted = self._value(
                rest, i, indent, path + (key,))
            self.meta[path + (key,)] = (
                line.no, indent + 1, rest, quoted)
            if key == "<<":
                merges.append((value, line.no, indent + 1))
            else:
                result[key] = value
        for source, merge_line, merge_col in merges:
            sources = source if isinstance(source, list) \
                else [source]
            for src in sources:
                if not isinstance(src, dict):
                    continue
                self.merges.append(
                    (path, merge_line, merge_col, set(src),
                     set(result)))
                for k, v in src.items():
                    if k not in result:
                        result[k] = v
        return result, i

    def _list(self, i, indent, path):
        result = []
        while i < len(self.lines):
            line = self.lines[i]
            if line.indent != indent or not (
                    line.content == "-" or
                    line.content.startswith("- ")):
                break
            idx = len(result)
            rest = line.content[1:].lstrip(" ")
            item_col = indent + (len(line.content) -
                                 len(rest)) if rest \
                else indent + 2
            if not rest:
                nxt = i + 1
                if nxt < len(self.lines) and \
                        self.lines[nxt].indent > indent:
                    value, i = self._block(
                        nxt, self.lines[nxt].indent,
                        path + (idx,))
                else:
                    value, i = None, i + 1
                self.meta[path + (idx,)] = (
                    line.no, indent + 1, "", False)
            elif rest == "-" or rest.startswith("- "):
                line.indent, line.content = item_col, rest
                value, i = self._list(i, item_col,
                                      path + (idx,))
            elif KEY_RE.match(rest) and \
                    not rest.startswith(("[", "{")):
                # "- key: value" opens a mapping whose keys
                # align under the first key.
                line.indent, line.content = item_col, rest
                value, i = self._mapping(i, item_col,
                                         path + (idx,))
            else:
                value, i, quoted = self._value(
                    rest, i, indent, path + (idx,))
                self.meta[path + (idx,)] = (
                    line.no, indent + 1, rest, quoted)
                # Plain-scalar continuation lines.
                while isinstance(value, str) and \
                        i < len(self.lines) and \
                        self.lines[i].indent > indent:
                    value = value + " " + \
                        self.lines[i].content
                    i += 1
            result.append(value)
        return result, i

    def _value(self, rest, i, key_indent, path):
        """Parse the value after ``key:`` (or a list dash).

        Returns (value, next_index, quoted). *i* is the index
        of the line carrying the key/dash.
        """
        rest = rest.strip()
        if rest.startswith("!!"):
            parts = rest.split(None, 1)
            rest = parts[1] if len(parts) > 1 else ""
        anchor = ANCHOR_RE.match(rest)
        if anchor:
            name, inner = anchor.group(1), \
                (anchor.group(2) or "").strip()
            value, nxt, quoted = self._value(
                inner, i, key_indent, path)
            self.anchors[name] = value
            return value, nxt, quoted
        alias = ALIAS_RE.match(rest)
        if alias:
            return self.anchors.get(alias.group(1), rest), \
                i + 1, False
        if re.match(r"^[|>][+-]?\d*$", rest):
            body = []
            nxt = i + 1
            while nxt < len(self.lines) and \
                    self.lines[nxt].indent > key_indent:
                body.append(self.lines[nxt].content)
                nxt += 1
            return "\n".join(body), nxt, True
        if rest.startswith(("[", "{")):
            text = rest
            nxt = i + 1
            while not _flow_balanced(text) and \
                    nxt < len(self.lines):
                text += " " + self.lines[nxt].content
                nxt += 1
            line = self.lines[i]
            value = self._flow(text, path, line.no,
                               key_indent + 1)
            return value, nxt, False
        if rest:
            value, quoted = _unquote(rest)
            return value, i + 1, quoted
        nxt = i + 1
        if nxt < len(self.lines):
            following = self.lines[nxt]
            if following.indent > key_indent:
                value, end = self._block(
                    nxt, following.indent, path)
                return value, end, False
            if following.indent == key_indent and (
                    following.content == "-" or
                    following.content.startswith("- ")):
                # YAML sequences may sit at the key's indent.
                value, end = self._list(nxt, key_indent, path)
                return value, end, False
        return None, i + 1, False

    def _flow(self, text, path, line_no, col):
        """Parse a one-line flow collection, recording meta."""
        pos = [0]

        def skip_ws():
            while pos[0] < len(text) and \
                    text[pos[0]] in " \t":
                pos[0] += 1

        def parse_value(sub_path):
            skip_ws()
            if pos[0] >= len(text):
                return None
            ch = text[pos[0]]
            if ch == "[":
                pos[0] += 1
                items = []
                while True:
                    skip_ws()
                    if pos[0] < len(text) and \
                            text[pos[0]] == "]":
                        pos[0] += 1
                        return items
                    items.append(parse_value(
                        sub_path + (len(items),)))
                    skip_ws()
                    if pos[0] < len(text) and \
                            text[pos[0]] == ",":
                        pos[0] += 1
            if ch == "{":
                pos[0] += 1
                mapping = {}
                while True:
                    skip_ws()
                    if pos[0] < len(text) and \
                            text[pos[0]] == "}":
                        pos[0] += 1
                        return mapping
                    key = parse_value(sub_path)
                    skip_ws()
                    if pos[0] < len(text) and \
                            text[pos[0]] == ":":
                        pos[0] += 1
                    value = parse_value(sub_path + (key,))
                    self.meta[sub_path + (key,)] = (
                        line_no, col, "", False)
                    mapping[key] = value
                    skip_ws()
                    if pos[0] < len(text) and \
                            text[pos[0]] == ",":
                        pos[0] += 1
            if ch in "\"'":
                end = pos[0] + 1
                while end < len(text):
                    if text[end] == ch and \
                            text[end - 1] != "\\":
                        break
                    end += 1
                token = text[pos[0]:end + 1]
                pos[0] = end + 1
                value, quoted = _unquote(token)
                self.meta[sub_path] = (line_no, col, token,
                                       quoted)
                return value
            start = pos[0]
            while pos[0] < len(text):
                ch = text[pos[0]]
                if ch in ",]}":
                    break
                if ch == ":" and (
                        pos[0] + 1 >= len(text) or
                        text[pos[0] + 1] in " ,]}"):
                    break
                pos[0] += 1
            token = text[start:pos[0]].strip()
            self.meta[sub_path] = (line_no, col, token, False)
            return token

        return parse_value(path)


def _flow_balanced(text):
    depth = 0
    in_single = in_double = False
    for ch in text:
        if in_double:
            if ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        elif ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth <= 0


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _text(value):
    return value if isinstance(value, str) else None


def _duration_seconds(value):
    """Seconds for a compose duration like 1m30s, or None."""
    if value is None:
        return None
    text = str(value).strip()
    if re.match(r"^\d+(\.\d+)?$", text):
        return float(text)
    factors = {"us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1.0,
               "m": 60.0, "h": 3600.0}
    total = 0.0
    pos = 0
    for match in re.finditer(r"(\d+(?:\.\d+)?)(us|µs|ms|s|m|h)",
                             text):
        if match.start() != pos:
            return None
        total += float(match.group(1)) * factors[match.group(2)]
        pos = match.end()
    return total if pos == len(text) and pos else None


def _port_range(value):
    """(low, high) for '8080' or '8000-8010', else None."""
    if value is None:
        return None
    text = str(value).strip()
    match = re.match(r"^(\d+)(?:-(\d+))?$", text)
    if not match:
        return None
    low = int(match.group(1))
    high = int(match.group(2)) if match.group(2) else low
    return (low, high)


def _parse_port_string(text, entry):
    if "/" in text:
        text, proto = text.rsplit("/", 1)
        if proto.lower() in ("tcp", "udp", "sctp"):
            entry["protocol"] = proto.lower()
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            entry["host_ip"] = text[1:end]
            text = text[end + 1:].lstrip(":")
            parts = text.split(":")
            if len(parts) >= 2:
                entry["host_port"] = _port_range(parts[0])
                entry["container_port"] = _port_range(parts[1])
            elif parts:
                entry["container_port"] = _port_range(parts[0])
            return
    parts = text.split(":")
    if len(parts) == 1:
        entry["container_port"] = _port_range(parts[0])
    elif len(parts) == 2:
        entry["host_port"] = _port_range(parts[0])
        entry["container_port"] = _port_range(parts[1])
    elif len(parts) >= 3:
        entry["host_ip"] = parts[0]
        entry["host_port"] = _port_range(parts[1])
        entry["container_port"] = _port_range(parts[2])


class _Scanner(object):
    def __init__(self, text, filename):
        self.filename = filename
        self.parser = _Parser(text)
        self.root = self.parser.parse()
        self.findings = []
        services = _as_dict(self.root).get("services")
        self.services = services if isinstance(services, dict) \
            else {}

    # -- finding plumbing -----------------------------------------
    def add(self, code, line, col, message, severity=None):
        self.findings.append(Finding(
            self.filename, line, col,
            severity or SEVERITIES[code], code, RULES[code],
            message))

    def meta(self, path):
        found = self.parser.meta.get(path)
        if found is not None:
            return found
        # Merged-in or flow values may have no entry of their
        # own; fall back to the nearest recorded ancestor.
        for cut in range(len(path) - 1, -1, -1):
            found = self.parser.meta.get(path[:cut])
            if found is not None:
                return found
        return (1, 1, "", False)

    def add_at(self, path, code, message, severity=None):
        line, col, _raw, _quoted = self.meta(path)
        self.add(code, line, col, message, severity)

    def is_true(self, path, value):
        text = _text(value)
        if text is None or self.meta(path)[3]:
            return False
        return text.strip().lower() in ("true", "yes", "on")

    # -- entry point ----------------------------------------------
    def run(self):
        self._check_syntax()
        if not self._check_structure():
            return self._sorted()
        self._check_top_level()
        for name in sorted(self.services):
            service = self.services[name]
            if isinstance(service, dict):
                self._check_service(name, service)
        self._check_depends_graph()
        self._check_published_ports()
        self._check_merge_keys()
        return self._sorted()

    def _sorted(self):
        self.findings.sort(key=lambda f: (f.line, f.col,
                                          f.code))
        return self.findings

    def _check_syntax(self):
        for line in self.parser.tabs:
            self.add(
                "DC002", line, 1,
                "tab indentation: YAML forbids tabs for "
                "indentation, and Compose rejects the file "
                "with a parser error that points at the "
                "wrong place more often than not. Replace "
                "the tabs with spaces (two per level is the "
                "compose convention) and set the editor to "
                "keep doing it")
        for path, key, line, first in self.parser.duplicates:
            where = ".".join(str(p) for p in path) or "the top level"
            self.add(
                "DC003", line, 1,
                "duplicate key %r under %s (first set on line "
                "%d): YAML mappings are not supposed to repeat "
                "a key, strict parsers including Compose's "
                "reject it, and lenient ones silently keep "
                "only one of the two values, so which "
                "configuration you get depends on the tool. "
                "Delete the stale copy"
                % (key, where, first))

    def _check_structure(self):
        root = self.root
        if not isinstance(root, dict) or not root:
            self.add(
                "DC001", 1, 1,
                "no compose structure found: the file has no "
                "top-level mapping with a services: key, so "
                "Compose has nothing to run. A compose file "
                "is a mapping whose services: key holds one "
                "mapping per container")
            return False
        if "services" not in root:
            hint = ""
            for key in root:
                if isinstance(key, str) and \
                        key.rstrip("s") in ("service", "servce",
                                            "servics"):
                    hint = (" (did you mean services:? %r is "
                            "not a key Compose reads)" % key)
                    break
            self.add(
                "DC001", 1, 1,
                "no services: key at the top level%s: "
                "Compose will refuse the file, and every "
                "other check here needs the services to "
                "look at" % hint)
            return False
        if not isinstance(root["services"], dict) or \
                not root["services"]:
            self.add_at(
                ("services",), "DC001",
                "services: is empty or is not a mapping of "
                "service name to service definition: Compose "
                "has nothing to start")
            return False
        ok = True
        for name, service in self.services.items():
            path = ("services", name)
            if not isinstance(service, dict):
                self.add_at(
                    path, "DC001",
                    "service %r is not a mapping: each service "
                    "is a mapping of options (image:, ports:, "
                    "environment:, ...) under its name" % name)
                ok = False
            elif not any(k in service for k in
                         ("image", "build", "extends")):
                self.add_at(
                    path, "DC001",
                    "service %r has neither image: nor build: "
                    "(and no extends: to inherit one from): "
                    "Compose cannot create a container "
                    "without knowing what to run" % name)
                ok = False
        return ok

    def _check_top_level(self):
        root = _as_dict(self.root)
        if "version" in root:
            self.add_at(
                ("version",), "DC004",
                "top-level version: %s is obsolete: current "
                "Compose ignores it entirely (and warns "
                "about it on every command), because the "
                "Compose Specification is versionless and "
                "the file format no longer gates features. "
                "Delete the key; nothing changes except the "
                "warning goes away"
                % (_text(root.get("version")) or ""))
        for section in ("secrets", "configs"):
            for name, spec in _as_dict(root.get(section)).items():
                spec = _as_dict(spec)
                if "file" in spec:
                    self.add_at(
                        (section, name, "file"), "DC044",
                        "%s %r is read from the file %s on "
                        "disk: that file is one careless "
                        "git add away from being committed "
                        "next to the compose file that "
                        "references it, and Compose mounts it "
                        "into the container as-is. Keep it out "
                        "of version control (.gitignore it), "
                        "or source it from the environment / "
                        "a secrets manager instead"
                        % (section[:-1], name, spec["file"]))

    # -- shared service helpers ------------------------------------
    def _db_like(self, name, service):
        image = (_text(service.get("image")) or "").lower()
        basename = image.rsplit("/", 1)[-1].split(":")[0] \
            .split("@")[0]
        if any(word in basename for word in DATABASE_WORDS):
            return True
        tokens = re.split(r"[-_]", name.lower())
        return any(t in ("db", "database", "cache", "queue")
                   for t in tokens)

    def _healthcheck_state(self, service):
        health = service.get("healthcheck")
        if not isinstance(health, dict):
            return "missing"
        if self.is_true(("services",), health.get("disable")) \
                or str(health.get("disable")).lower() == "true":
            return "disabled"
        test = health.get("test")
        parts = [str(p).upper() for p in _as_list(test)]
        if parts and parts[0] == "NONE":
            return "disabled"
        if isinstance(test, str) and \
                test.strip().upper() == "NONE":
            return "disabled"
        return "present" if test is not None else "missing"

    def _env_entries(self, name, service):
        """(key, value_or_None, path, from_map) tuples."""
        entries = []
        env = service.get("environment")
        base = ("services", name, "environment")
        if isinstance(env, dict):
            for key, value in env.items():
                entries.append((str(key), _text(value),
                                base + (key,), True))
        elif isinstance(env, list):
            for idx, item in enumerate(env):
                text = _text(item)
                if text is None:
                    continue
                if "=" in text:
                    key, value = text.split("=", 1)
                else:
                    key, value = text, None
                entries.append((key.strip(), value,
                                base + (idx,), False))
        return entries

    def _depends_entries(self, name, service):
        """(target, condition_or_None, path) tuples."""
        entries = []
        depends = service.get("depends_on")
        base = ("services", name, "depends_on")
        if isinstance(depends, dict):
            for target, spec in depends.items():
                condition = None
                if isinstance(spec, dict):
                    condition = _text(spec.get("condition"))
                entries.append((str(target), condition,
                                base + (target,)))
        elif isinstance(depends, list):
            for idx, item in enumerate(depends):
                if _text(item):
                    entries.append((item, None, base + (idx,)))
        return entries

    def _port_entries(self, name, service):
        """Dicts describing each ports: entry."""
        entries = []
        base = ("services", name, "ports")
        for idx, item in enumerate(_as_list(service.get("ports"))):
            path = base + (idx,)
            entry = {"host_ip": None, "host_port": None,
                     "container_port": None, "protocol": "tcp",
                     "path": path, "raw": _text(item),
                     "quoted": self.meta(path)[3]}
            if isinstance(item, dict):
                entry["host_ip"] = _text(item.get("host_ip"))
                entry["host_port"] = _port_range(
                    item.get("published"))
                entry["container_port"] = _port_range(
                    item.get("target"))
                entry["protocol"] = (
                    _text(item.get("protocol")) or "tcp").lower()
            elif _text(item) is not None:
                _parse_port_string(item.strip(), entry)
            entries.append(entry)
        return entries

    def _volume_entries(self, name, service):
        """(source, target, mode, path, read_only) tuples."""
        entries = []
        base = ("services", name, "volumes")
        for idx, item in enumerate(
                _as_list(service.get("volumes"))):
            path = base + (idx,)
            if isinstance(item, dict):
                entries.append((
                    _text(item.get("source")),
                    _text(item.get("target")),
                    "ro" if str(item.get("read_only")).lower()
                    == "true" else "rw",
                    path,
                    str(item.get("read_only")).lower() == "true"))
            elif _text(item) is not None:
                parts = item.split(":")
                if len(parts) == 1:
                    entries.append((None, parts[0], "rw", path,
                                    False))
                else:
                    mode = parts[2] if len(parts) > 2 else "rw"
                    entries.append((
                        parts[0], parts[1], mode, path,
                        "ro" in mode.split(",")))
        return entries


    # -- per-service checks ----------------------------------------
    def _check_service(self, name, service):
        path = ("services", name)
        self._check_isolation(name, service, path)
        self._check_image(name, service, path)
        self._check_secrets(name, service, path)
        self._check_ports(name, service, path)
        self._check_volumes(name, service, path)
        self._check_lifecycle(name, service, path)
        self._check_misc(name, service, path)

    def _check_isolation(self, name, service, path):
        if self.is_true(path + ("privileged",),
                        service.get("privileged")):
            self.add_at(
                path + ("privileged",), "DC005",
                "service %r runs privileged: the container "
                "gets every Linux capability, access to all "
                "host devices, and no seccomp/AppArmor "
                "confinement worth the name, which is root on "
                "the host with one extra step. Drop it and "
                "add back only the specific cap_add / devices "
                "the workload actually needs" % name)
        network_mode = _text(service.get("network_mode")) or ""
        if network_mode == "host":
            self.add_at(
                path + ("network_mode",), "DC006",
                "service %r uses network_mode: host: it "
                "shares the host's network namespace, so "
                "ports: mappings are ignored, every port it "
                "opens is a host port, and it can reach "
                "services bound to the host's localhost, "
                "including cloud metadata endpoints on some "
                "setups. Use the default bridge network and "
                "publish only the ports you mean to" % name)
        for key in ("pid", "ipc", "cgroupns", "userns_mode"):
            if (_text(service.get(key)) or "") == "host":
                self.add_at(
                    path + (key,), "DC007",
                    "service %r sets %s: host: it shares the "
                    "host's %s namespace, so container "
                    "isolation for that dimension is gone "
                    "(host processes visible and signalable, "
                    "shared memory with the host, or uid "
                    "mapping switched off). Remove it unless "
                    "this is a monitoring agent that genuinely "
                    "needs the host view, and treat it as host "
                    "software if it is" % (name, key, key))
        for idx, cap in enumerate(
                _as_list(service.get("cap_add"))):
            cap_name = (str(cap).upper()
                        .removeprefix("CAP_"))
            if cap_name in DANGEROUS_CAPS:
                severity = "error" if cap_name in (
                    "ALL", "SYS_ADMIN") else None
                self.add_at(
                    path + ("cap_add", idx), "DC008",
                    "service %r adds capability %s: %s. "
                    "Capabilities are the pieces root is made "
                    "of; hand back the smallest one that "
                    "works, or none"
                    % (name, cap_name,
                       "SYS_ADMIN is close enough to "
                       "privileged that kernel exploits and "
                       "mount tricks both start there, and "
                       "ALL is privileged spelled differently"
                       if severity else
                       "it widens what a compromised process "
                       "in the container can do to the host "
                       "well beyond the default set"),
                    severity=severity)
        for idx, opt in enumerate(
                _as_list(service.get("security_opt"))):
            text = str(opt).lower()
            if "unconfined" in text or \
                    text in ("label:disable", "label=disable"):
                self.add_at(
                    path + ("security_opt", idx), "DC009",
                    "service %r sets security_opt %r: that "
                    "switches off the seccomp/AppArmor/SELinux "
                    "profile that limits which syscalls and "
                    "paths a compromised process can use. If "
                    "a specific syscall is being blocked, "
                    "allow that one in a custom profile "
                    "instead of removing the fence" % (name, opt))
        for idx, device in enumerate(
                _as_list(service.get("devices"))):
            source = str(device).split(":")[0]
            if source in ("/dev", "/dev/"):
                self.add_at(
                    path + ("devices", idx), "DC012",
                    "service %r maps the whole of /dev into "
                    "the container: every host disk, tty and "
                    "device node, which is a short walk to "
                    "reading the host filesystem raw. Map the "
                    "one device node the workload needs "
                    "(/dev/kvm, /dev/ttyUSB0, ...)" % name)
        for idx, rule in enumerate(
                _as_list(service.get("device_cgroup_rules"))):
            if re.match(r"^\s*a\s+\*:\*", str(rule)):
                self.add_at(
                    path + ("device_cgroup_rules", idx), "DC012",
                    "service %r allows all devices through "
                    "device_cgroup_rules %r: the cgroup device "
                    "controller stops restricting anything, "
                    "and with mknod a process can create and "
                    "open host device nodes. Name the major:"
                    "minor numbers you actually need"
                    % (name, rule))
        user = _text(service.get("user"))
        if user is not None and \
                user.strip().lower() in ("root", "0", "0:0",
                                         "root:root"):
            self.add_at(
                path + ("user",), "DC025",
                "service %r explicitly runs as root "
                "(user: %s): a process escape or a mounted "
                "volume write lands as host uid 0 wherever "
                "the mount allows it, and files the container "
                "creates in bind mounts are root-owned on the "
                "host. Run as a non-root uid (user: "
                "\"10001:10001\") and fix volume ownership "
                "once" % (name, user))
        if "_" in name:
            self.add_at(
                path, "DC040",
                "service name %r contains an underscore: it "
                "becomes a DNS name on the compose network, "
                "and underscores are not valid in DNS "
                "hostnames, so some resolvers, HTTP clients "
                "and TLS stacks reject or mishandle it while "
                "others accept it, which makes the failure "
                "depend on which library connects. Use "
                "hyphens: %s" % (name, name.replace("_", "-")))

    def _check_image(self, name, service, path):
        image = _text(service.get("image"))
        if image is None:
            return
        image = image.strip()
        if "${" in image:
            if re.search(r":-?latest\}", image):
                self.add_at(
                    path + ("image",), "DC013",
                    "image %r for service %r falls back to "
                    "the latest tag when the variable is "
                    "unset: the environment that forgets to "
                    "set it silently runs whatever is newest "
                    "that day. Default to a pinned version, "
                    "or fail loudly with ${VAR:?}"
                    % (image, name))
            return
        if "@sha256:" in image:
            return
        last = image.rsplit("/", 1)[-1]
        tag = last.rsplit(":", 1)[1] if ":" in last else None
        if tag is None or tag == "latest":
            self.add_at(
                path + ("image",), "DC013",
                "image %r for service %r is %s: every pull "
                "can bring a different release, including a "
                "major version with breaking changes and, "
                "for databases, a data directory the new "
                "version refuses or migrates irreversibly. "
                "Pin at least a version tag (postgres:16.4), "
                "and a digest for anything you deploy"
                % (image, name,
                   "untagged, which means :latest"
                   if tag is None else "tagged :latest"))
        else:
            self.add_at(
                path + ("image",), "DC014",
                "image %r for service %r is pinned to a tag "
                "but not a digest: tags are mutable, so the "
                "same compose file can run different bytes "
                "after a re-push, a registry compromise, or "
                "a maintainer rebuilding the tag. Pin "
                "image: name:tag@sha256:... for deploys you "
                "need to reproduce" % (image, name))

    def _check_secrets(self, name, service, path):
        for key, value, entry_path, from_map in \
                self._env_entries(name, service):
            upper = key.upper()
            tls_off = (
                (upper in ("NODE_TLS_REJECT_UNAUTHORIZED",
                           "PYTHONHTTPSVERIFY") and
                 (value or "").strip() == "0") or
                (upper == "GIT_SSL_NO_VERIFY" and
                 (value or "").strip().lower() in
                 ("1", "true", "yes")))
            if tls_off:
                self.add_at(
                    entry_path, "DC051",
                    "%s=%s on service %r disables TLS "
                    "certificate verification for "
                    "everything the process fetches: any "
                    "machine in the middle can present any "
                    "certificate and read or alter the "
                    "traffic, credentials included. "
                    "Install the CA you actually need "
                    "instead" % (key, value, name))
            if from_map and value is not None and \
                    not self.meta(entry_path)[3] and \
                    value.strip().lower() in (
                        "yes", "no", "on", "off", "y", "n"):
                self.add_at(
                    entry_path, "DC032",
                    "environment value %s: %s on service %r "
                    "is unquoted, so YAML reads it as a "
                    "boolean and the container receives %r, "
                    "not %r (the same trap turns the country "
                    "code NO into false). Quote it: %s: %r"
                    % (key, value, name,
                       "true" if value.strip().lower() in
                       ("yes", "on", "y") else "false",
                       value, key, value))
            if not SECRET_NAME_RE.search(key) or \
                    upper.endswith(("_FILE", "_PATH")):
                continue
            if value is None or value == "":
                continue
            if "${" in value or value.startswith("$"):
                self._check_secret_interpolation(
                    name, key, value, entry_path)
            else:
                weak = value.strip().lower() in \
                    WEAK_SECRET_VALUES
                self.add_at(
                    entry_path, "DC015",
                    "%s on service %r is a literal secret in "
                    "the compose file%s: it is in git history "
                    "for anyone with repo access, in docker "
                    "inspect output, and in every backup of "
                    "either, forever, even after you change "
                    "it. Source it from the environment with "
                    "a guard (%s: ${%s:?set %s}) or a compose "
                    "secret, and rotate this one"
                    % (key, name,
                       ", and a guessable one at that" if weak
                       else "", key, key, key))
        build = service.get("build")
        if isinstance(build, dict):
            args = build.get("args")
            base = path + ("build", "args")
            pairs = []
            if isinstance(args, dict):
                pairs = [(str(k), base + (k,))
                         for k in args]
            elif isinstance(args, list):
                pairs = [(str(item).split("=", 1)[0].strip(),
                          base + (idx,))
                         for idx, item in enumerate(args)]
            for key, arg_path in pairs:
                if SECRET_NAME_RE.search(key) and \
                        not key.upper().endswith(("_FILE",
                                                  "_PATH")):
                    self.add_at(
                        arg_path, "DC016",
                        "build arg %s on service %r looks like "
                        "a secret: build args are baked into "
                        "the image's history/config metadata, "
                        "so anyone who can pull the image can "
                        "read the value back out, even if the "
                        "final stage never uses it. Use a "
                        "BuildKit secret mount "
                        "(--mount=type=secret) for build-time "
                        "credentials" % (key, name))

    def _check_secret_interpolation(self, name, key, value,
                                    entry_path):
        for match in INTERPOLATION_RE.finditer(value):
            inner = match.group(1)
            var = re.match(r"[A-Za-z_][A-Za-z0-9_]*", inner)
            var_name = var.group(0) if var else inner
            rest = inner[var.end():] if var else ""
            if rest.startswith((":-", "-")):
                default = rest[2:] if rest.startswith(":-") \
                    else rest[1:]
                if default == "":
                    detail = "falls back to an empty string"
                else:
                    detail = "falls back to the literal " \
                        "default %r, which is committed to " \
                        "the repo and known to every reader" \
                        % default
                self.add_at(
                    entry_path, "DC030",
                    "%s on service %r %s when %s is unset: "
                    "the stack starts anyway, with an empty "
                    "or known credential, instead of failing "
                    "where the mistake is. Use ${%s:?set %s} "
                    "so a missing secret stops the deploy"
                    % (key, name, detail, var_name,
                       var_name, var_name))
                return
            if rest.startswith((":?", "?", ":+", "+")):
                return
            self.add_at(
                entry_path, "DC031",
                "%s on service %r is ${%s} with no guard: "
                "when %s is unset, Compose warns once in "
                "passing and substitutes an empty string, "
                "so the service starts with a blank "
                "credential and fails later, somewhere "
                "less obvious. Use ${%s:?set %s} to fail "
                "at startup instead"
                % (key, name, var_name, var_name,
                   var_name, var_name))
            return
        if re.match(r"^\$[A-Za-z_][A-Za-z0-9_]*$", value):
            self.add_at(
                entry_path, "DC031",
                "%s on service %r is %s with no guard: when "
                "the variable is unset, Compose substitutes "
                "an empty string and the service starts "
                "with a blank credential. Use ${VAR:?} to "
                "fail at startup instead" % (key, name, value))


    def _check_ports(self, name, service, path):
        entries = self._port_entries(name, service)
        for entry in entries:
            host_ip = entry["host_ip"]
            host = entry["host_port"]
            container = entry["container_port"]
            if host_ip in ("0.0.0.0", "::"):
                self.add_at(
                    entry["path"], "DC018",
                    "service %r publishes a port bound to "
                    "%s explicitly: that is every interface "
                    "the host has, including the public one "
                    "on a cloud VM, not just localhost. If "
                    "only local processes or a reverse proxy "
                    "on this host need it, bind "
                    "127.0.0.1:HOST:CONTAINER; if it really "
                    "is public, a firewall rule should be "
                    "the thing that says so"
                    % (name, host_ip))
            if host is not None and container is not None:
                for port in range(container[0],
                                  container[1] + 1):
                    if port in DATABASE_PORTS and \
                            host_ip not in ("127.0.0.1", "::1",
                                            "localhost"):
                        severity = "error" if port in (
                            2375, 2376) else None
                        self.add_at(
                            entry["path"], "DC017",
                            "service %r publishes container "
                            "port %d (%s) on host port %d%s: "
                            "published ports bind all host "
                            "interfaces by default, so on any "
                            "host with a public address this "
                            "is reachable from the internet "
                            "and will be found by scanners, "
                            "with only the service's own "
                            "password in the way. Other "
                            "services reach it over the "
                            "compose network without any "
                            "published port; for local "
                            "debugging bind 127.0.0.1:%d:%d"
                            % (name, port,
                               DATABASE_PORTS[port], host[0],
                               " bound to %s" % host_ip
                               if host_ip else "",
                               host[0], port),
                            severity=severity)
                        break
            for label, rng in (("host", host),
                               ("container", container)):
                if rng is not None and rng[1] - rng[0] + 1 > 100:
                    self.add_at(
                        entry["path"], "DC042",
                        "service %r publishes a %s port range "
                        "of %d ports (%d-%d): that is a wide "
                        "hole in whatever firewall story the "
                        "host had, and a large surface for "
                        "collisions with other stacks. Publish "
                        "the ports the service actually "
                        "listens on"
                        % (name, label, rng[1] - rng[0] + 1,
                           rng[0], rng[1]))
                    break
            raw = entry["raw"]
            if raw and not entry["quoted"]:
                match = re.match(r"^(\d+):(\d+)$", raw.strip())
                if match and int(match.group(1)) < 60 and \
                        int(match.group(2)) < 60:
                    self.add_at(
                        entry["path"], "DC043",
                        "port mapping %s on service %r is "
                        "unquoted and both sides are under "
                        "60: YAML 1.1 parsers read a value "
                        "like 22:22 as a sexagesimal "
                        "(base-60) number, 1342, not as a "
                        "port pair, and older Compose "
                        "releases did exactly that. Quote "
                        "port mappings: %r"
                        % (raw, name, raw.strip()))
        if service.get("expose") is not None and \
                not service.get("ports"):
            self.add_at(
                path + ("expose",), "DC024",
                "service %r sets expose: but no ports: "
                "expose only documents the port and makes "
                "it reachable between containers on the "
                "compose network (which it already is); it "
                "publishes nothing to the host, so "
                "localhost will refuse the connection. If "
                "the host needs it, use ports:; if only "
                "other services do, expose: is documentation "
                "and can stay" % name)
        network_mode = _text(service.get("network_mode")) or ""
        if network_mode.startswith(("service:", "container:")) \
                and service.get("ports"):
            self.add_at(
                path + ("network_mode",), "DC049",
                "service %r shares another container's "
                "network namespace (network_mode: %s) and "
                "also sets ports:: port publishing belongs "
                "to the namespace owner, so these mappings "
                "are ignored and the service is reachable "
                "only through the other container's "
                "published ports. Move the ports: to that "
                "service" % (name, network_mode))

    def _check_volumes(self, name, service, path):
        for source, target, mode, vol_path, read_only in \
                self._volume_entries(name, service):
            if not source:
                continue
            normalized = source.rstrip("/") or "/"
            if normalized.endswith("docker.sock"):
                self.add_at(
                    vol_path, "DC010",
                    "service %r mounts the Docker socket "
                    "(%s): anything that can write to that "
                    "socket can start a privileged container "
                    "with the host filesystem mounted, which "
                    "is root on the host, so a compromise of "
                    "this service is a compromise of the "
                    "machine and every other stack on it. "
                    "Use a socket proxy that allowlists the "
                    "few API calls needed, or move the "
                    "Docker access out of the container"
                    % (name, source))
                continue
            sensitive = normalized in SENSITIVE_MOUNT_SOURCES \
                or normalized.startswith(("/root/", "/home/")) \
                and normalized.count("/") <= 2 \
                or normalized.startswith(("~/", "$HOME/",
                                          "${HOME}/"))
            if sensitive:
                self.add_at(
                    vol_path, "DC011",
                    "service %r bind-mounts %s into the "
                    "container%s: that is host territory "
                    "(credentials, configuration, other "
                    "users' files, the Docker data "
                    "directory), and a compromised or buggy "
                    "process can read%s it. Mount the "
                    "specific subdirectory the service "
                    "needs, read-only where possible"
                    % (name, source,
                       " read-only" if read_only else
                       " read-write",
                       "" if read_only else " and modify"),
                    severity="warning" if read_only else None)
        if service.get("volumes_from"):
            self.add_at(
                path + ("volumes_from",), "DC047",
                "service %r uses volumes_from: it inherits "
                "another container's mounts wholesale, "
                "including ones added later for unrelated "
                "reasons, and ties this service's lifecycle "
                "to that container existing. Name the "
                "volumes it actually needs under volumes: "
                "so the sharing is explicit" % name)

    def _check_lifecycle(self, name, service, path):
        restart = _text(service.get("restart"))
        restart_path = path + ("restart",)
        if restart is not None and \
                not self.meta(restart_path)[3] and \
                restart.strip().lower() in ("no", "off",
                                            "false"):
            self.add_at(
                restart_path, "DC027",
                "restart: %s on service %r is unquoted, so "
                "YAML reads it as the boolean false, not "
                "the string \"no\" Compose expects; the "
                "Compose documentation calls this out "
                "specifically because it has bitten "
                "everyone. Quote it: restart: \"no\""
                % (restart, name))
        elif restart is not None and \
                restart.strip() == "on-failure":
            self.add_at(
                restart_path, "DC028",
                "service %r restarts on-failure with no "
                "retry limit: a container that crashes on "
                "boot (bad config, missing secret, schema "
                "mismatch) restarts forever, filling logs "
                "and hiding the failure behind a process "
                "that always looks recently started. Cap "
                "it, e.g. restart: on-failure:5, so a "
                "broken deploy stays visibly broken" % name)
        if restart is None and service.get("ports"):
            self.add_at(
                path, "DC029",
                "service %r publishes ports but sets no "
                "restart policy: after a host reboot or a "
                "daemon restart it stays down until "
                "somebody notices and runs docker compose "
                "up, which is usually a user. Long-running "
                "services want restart: unless-stopped"
                % name)
        state = self._healthcheck_state(service)
        if state == "disabled":
            self.add_at(
                path + ("healthcheck",), "DC050",
                "service %r disables its healthcheck "
                "(test: [\"NONE\"] or disable: true): "
                "anything waiting on condition: "
                "service_healthy has nothing to wait for, "
                "and docker ps reports the container as "
                "running whether or not the process inside "
                "is serving. Define a real test, or remove "
                "the healthcheck block and the conditions "
                "that depend on it" % name)
        elif state == "missing" and \
                self._db_like(name, service):
            self.add_at(
                path, "DC021",
                "service %r looks like a database or queue "
                "and defines no healthcheck: dependents "
                "can only wait for the container to start, "
                "not for it to accept connections, so "
                "first-boot crashes and restart loops are "
                "baked in. Add a healthcheck (pg_isready, "
                "redis-cli ping, mysqladmin ping, ...) and "
                "gate dependents on condition: "
                "service_healthy" % name)
        grace = _duration_seconds(
            service.get("stop_grace_period"))
        if grace is not None and grace < 10 and \
                self._db_like(name, service):
            self.add_at(
                path + ("stop_grace_period",), "DC045",
                "service %r is a database with "
                "stop_grace_period %s: when the grace "
                "period expires Compose sends SIGKILL, and "
                "a database killed mid-checkpoint or "
                "mid-transaction recovers by replaying "
                "logs at best and corrupting data at "
                "worst. Give it at least the 10s default, "
                "30s-60s for anything with real data"
                % (name, service.get("stop_grace_period")))
        command_text = self._command_text(service)
        for key in ("command", "entrypoint"):
            value = service.get(key)
            parts = [str(p) for p in _as_list(value)]
            shell = False
            if isinstance(value, str) and re.match(
                    r"^\s*(/bin/)?(sh|bash|ash|zsh)\s+-c\b",
                    value):
                shell = True
            if len(parts) >= 2 and \
                    parts[0].rsplit("/", 1)[-1] in (
                        "sh", "bash", "ash", "zsh") and \
                    parts[1] == "-c":
                shell = True
            if shell:
                self.add_at(
                    path + (key,), "DC026",
                    "service %r runs its %s through a shell "
                    "(sh -c): the shell becomes PID 1, so "
                    "SIGTERM from docker compose down goes "
                    "to the shell instead of the application "
                    "(shutdowns hang until the grace period "
                    "kills it), zombie children are not "
                    "reaped, and quoting/interpolation "
                    "surprises multiply. Use the exec form "
                    "(%s: [\"app\", \"--flag\"]) or set "
                    "init: true and exec the real process"
                    % (name, key, key))
        if "--insecure" in command_text or \
                "api.insecure=true" in command_text:
            self.add_at(
                path, "DC051",
                "service %r passes an insecure flag in its "
                "command/entrypoint (%s): TLS verification "
                "or the admin API's authentication is off, "
                "which tends to survive from a debugging "
                "session into the deployed stack. Remove "
                "it and fix the certificate or credential "
                "it was working around"
                % (name, "--api.insecure=true"
                   if "api.insecure=true" in command_text
                   else "--insecure"))
        if self.is_true(path + ("stdin_open",),
                        service.get("stdin_open")) and \
                self.is_true(path + ("tty",),
                             service.get("tty")):
            self.add_at(
                path + ("tty",), "DC054",
                "service %r sets both stdin_open and tty: "
                "that is the keep-an-idle-container-alive "
                "pattern, and in a deployed stack it "
                "usually means a container that never "
                "exits, never signals failure, and holds "
                "its ports and volumes while doing "
                "nothing. If it is a shell you exec into, "
                "keep it out of the production file "
                "(profiles: help here)" % name)
        if not self.is_true(path + ("read_only",),
                            service.get("read_only")):
            self.add_at(
                path, "DC046",
                "service %r does not set read_only: true: "
                "its root filesystem is writable, so a "
                "compromised process can drop binaries, "
                "edit its own code, and persist inside "
                "the container. Set read_only: true and "
                "give the paths that genuinely need "
                "writes a tmpfs: or a volume" % name)

    def _command_text(self, service):
        parts = []
        for key in ("command", "entrypoint"):
            value = service.get(key)
            if isinstance(value, str):
                parts.append(value)
            elif isinstance(value, list):
                parts.extend(str(p) for p in value)
        return " ".join(parts)

    def _check_misc(self, name, service, path):
        if _text(service.get("pull_policy")) == "always":
            self.add_at(
                path + ("pull_policy",), "DC038",
                "service %r sets pull_policy: always: every "
                "docker compose up hits the registry and "
                "takes whatever the tag points at now, so "
                "deploys are not reproducible, a registry "
                "outage blocks a restart, and a bad push "
                "reaches you before it reaches anyone's "
                "changelog. Pull deliberately, on deploy, "
                "not on every start" % name)
        if service.get("container_name"):
            replicas = _as_dict(service.get("deploy")) \
                .get("replicas")
            scaled = False
            try:
                scaled = int(str(replicas)) > 1
            except (TypeError, ValueError):
                pass
            self.add_at(
                path + ("container_name",), "DC022",
                "service %r hardcodes container_name: %s: "
                "the service can never scale past one "
                "replica%s, and a second checkout of the "
                "same project (or a leftover container) "
                "collides on the name and fails to start. "
                "Let Compose name containers "
                "(project-service-1) and reach the service "
                "by its service name"
                % (name, service["container_name"],
                   ", which conflicts with the deploy "
                   "replicas set here" if scaled else ""))
        if service.get("links"):
            self.add_at(
                path + ("links",), "DC023",
                "service %r uses links:: deprecated since "
                "the user-defined network era, it injects "
                "environment variables and /etc/hosts "
                "entries that behave differently from DNS "
                "service discovery, and it does not work "
                "the same across Compose implementations. "
                "Services on a shared network already "
                "resolve each other by name; delete links: "
                "and use depends_on for startup order"
                % name)
        logging_cfg = _as_dict(service.get("logging"))
        driver = _text(logging_cfg.get("driver"))
        if driver == "none":
            self.add_at(
                path + ("logging",), "DC034",
                "service %r sets logging driver none: its "
                "output is discarded entirely, so when it "
                "crashes at 3 a.m. there is no log to read "
                "and docker compose logs shows nothing. "
                "Keep the default driver with rotation, "
                "or ship logs somewhere you can query"
                % name)
        elif driver not in NONLOCAL_LOG_DRIVERS:
            options = _as_dict(logging_cfg.get("options"))
            if "max-size" not in options:
                self.add_at(
                    path + ("logging",) if logging_cfg
                    else path, "DC033",
                    "service %r sets no log rotation "
                    "(logging options max-size): unless the "
                    "daemon is configured otherwise, the "
                    "default json-file driver appends "
                    "forever, and a chatty or crash-looping "
                    "container fills the host disk, taking "
                    "every other stack with it. Set "
                    "logging: {driver: json-file, options: "
                    "{max-size: \"10m\", max-file: \"3\"}}"
                    % name)
        deprecated = [k for k in service
                      if k in DEPRECATED_KEYS]
        if deprecated:
            self.add_at(
                path + (deprecated[0],), "DC035",
                "service %r uses deprecated key(s) %s: "
                "these are Compose Specification "
                "leftovers from the v2 file format, "
                "translated for compatibility where they "
                "are honored at all, and silently ignored "
                "by some implementations. Use "
                "deploy.resources.limits / reservations "
                "instead" % (name, ", ".join(
                    sorted(deprecated))))
        deploy = _as_dict(service.get("deploy"))
        swarm_keys = [k for k in deploy
                      if k in SWARM_ONLY_DEPLOY_KEYS]
        if swarm_keys:
            self.add_at(
                path + ("deploy",), "DC036",
                "service %r sets deploy option(s) %s: "
                "those are Swarm-only, and plain docker "
                "compose ignores them (with at most a "
                "warning), so the placement, update and "
                "endpoint behavior described here is not "
                "happening. Keep them only if this file "
                "is genuinely deployed with docker stack, "
                "and do not rely on them locally"
                % (name, ", ".join(sorted(swarm_keys))))
        if service.get("extends") is not None:
            self.add_at(
                path + ("extends",), "DC039",
                "service %r uses extends:: multi-value "
                "options (ports, expose, environment, "
                "labels, volumes) are merged and "
                "concatenated rather than replaced, "
                "depends_on / volumes_from / "
                "container_name are not inherited at all, "
                "and relative paths resolve against the "
                "extended file. The effective service is "
                "the union of two files, which surprises "
                "people; docker compose config shows the "
                "merged result" % name)
        for idx, sysctl in enumerate(
                _as_list(service.get("sysctls"))):
            self._check_sysctl(name, str(sysctl),
                               path + ("sysctls", idx))
        for key, value in _as_dict(service.get("sysctls")).items():
            self._check_sysctl(name, "%s=%s" % (key, value),
                               path + ("sysctls", key))
        networks = service.get("networks")
        if isinstance(networks, dict):
            top_networks = _as_dict(
                _as_dict(self.root).get("networks"))
            for net_name, spec in networks.items():
                spec = _as_dict(spec)
                for addr_key in ("ipv4_address",
                                 "ipv6_address"):
                    if addr_key not in spec:
                        continue
                    top = _as_dict(top_networks.get(net_name))
                    ipam = _as_dict(top.get("ipam"))
                    configs = _as_list(ipam.get("config"))
                    has_subnet = any(
                        isinstance(c, dict) and "subnet" in c
                        for c in configs)
                    if not has_subnet:
                        self.add_at(
                            path + ("networks", net_name,
                                    addr_key), "DC037",
                            "service %r pins %s %s on "
                            "network %r, but that network "
                            "defines no ipam subnet: Compose "
                            "picks the subnet itself, so the "
                            "address can fall outside it or "
                            "collide with an address Compose "
                            "hands to another container, and "
                            "startup fails or, worse, "
                            "succeeds with the wrong "
                            "topology. Define the subnet "
                            "under networks: %s: ipam: "
                            "config:, or drop the static "
                            "address and use the service name"
                            % (name, addr_key, spec[addr_key],
                               net_name, net_name))

    def _check_sysctl(self, name, text, sysctl_path):
        key = text.split("=", 1)[0].strip()
        value = text.split("=", 1)[1].strip() \
            if "=" in text else ""
        dangerous = key.startswith("kernel.") or \
            (key == "net.ipv4.ip_forward" and value == "1") \
            or (key.endswith("rp_filter") and value == "0") \
            or key in ("net.ipv4.conf.all.forwarding",
                       "fs.suid_dumpable")
        if dangerous:
            self.add_at(
                sysctl_path, "DC053",
                "service %r sets sysctl %s: that changes "
                "kernel networking/security behavior for "
                "the container's namespace (packet "
                "forwarding, reverse-path filtering, or "
                "kernel-wide knobs), which is how a "
                "container becomes a router or weakens "
                "spoofing defenses for its neighbors. Keep "
                "it only if this service is deliberately "
                "network infrastructure" % (name, text))

    # -- cross-service checks --------------------------------------
    def _check_depends_graph(self):
        for name, service in self.services.items():
            if not isinstance(service, dict):
                continue
            for target, condition, dep_path in \
                    self._depends_entries(name, service):
                target_service = self.services.get(target)
                if not isinstance(target_service, dict):
                    continue
                state = self._healthcheck_state(target_service)
                if condition == "service_healthy" and \
                        state != "present":
                    self.add_at(
                        dep_path, "DC020",
                        "service %r waits for %r to be "
                        "healthy, but %r defines no "
                        "healthcheck: there is no test that "
                        "can ever report healthy, so startup "
                        "stalls or fails depending on the "
                        "Compose version. Add a healthcheck "
                        "to %r, or wait on service_started "
                        "and retry in the application"
                        % (name, target, target, target))
                elif condition in (None, "service_started") and \
                        (state == "present" or
                         self._db_like(target, target_service)):
                    self.add_at(
                        dep_path, "DC019",
                        "service %r depends on %r without "
                        "condition: service_healthy: "
                        "depends_on waits for the container "
                        "process to start, not for %s to "
                        "accept connections, so %r can crash "
                        "on boot racing a database that is "
                        "still initializing. %s"
                        % (name, target, target, name,
                           "%r already defines a healthcheck; "
                           "gate on it" % target
                           if state == "present" else
                           "Add a healthcheck to %r and gate "
                           "on it, and make %r retry its "
                           "first connection anyway"
                           % (target, name)))
        # Cycle detection over depends_on edges.
        graph = {}
        for name, service in self.services.items():
            if isinstance(service, dict):
                graph[name] = [t for t, _c, _p in
                               self._depends_entries(name, service)
                               if t in self.services]
        visited, stack = set(), []

        def visit(node):
            visited.add(node)
            stack.append(node)
            for nxt in graph.get(node, []):
                if nxt in stack:
                    cycle = stack[stack.index(nxt):] + [nxt]
                    self.add_at(
                        ("services", node, "depends_on"),
                        "DC048",
                        "depends_on cycle: %s. Compose "
                        "refuses to start a cyclic stack, "
                        "and the cycle usually means one of "
                        "these services should retry its "
                        "connection instead of ordering "
                        "against the other"
                        % " -> ".join(cycle))
                elif nxt not in visited:
                    visit(nxt)
            stack.pop()

        for node in sorted(graph):
            if node not in visited:
                visit(node)

    def _check_published_ports(self):
        seen = []  # (port, protocol, host_ip, service, path)
        for name in sorted(self.services):
            service = self.services[name]
            if not isinstance(service, dict):
                continue
            for entry in self._port_entries(name, service):
                host = entry["host_port"]
                if host is None:
                    continue
                for port in range(host[0],
                                  min(host[1], host[0] + 512) + 1):
                    for (seen_port, proto, seen_ip,
                         seen_service, _p) in seen:
                        if seen_port != port or \
                                proto != entry["protocol"]:
                            continue
                        wildcard = (None, "0.0.0.0", "::")
                        if seen_ip in wildcard or \
                                entry["host_ip"] in wildcard or \
                                seen_ip == entry["host_ip"]:
                            self.add_at(
                                entry["path"], "DC041",
                                "host port %d/%s is published "
                                "by both %r and %r: the second "
                                "bind fails at startup with "
                                "\"port is already allocated\", "
                                "and which service wins depends "
                                "on start order. Give each "
                                "service its own host port, or "
                                "drop the published port and "
                                "use the compose network"
                                % (port, entry["protocol"],
                                   seen_service, name))
                            break
                    seen.append((port, entry["protocol"],
                                 entry["host_ip"], name,
                                 entry["path"]))

    def _check_merge_keys(self):
        interesting = {"environment", "ports", "volumes",
                       "labels", "depends_on", "expose"}
        for path, line, col, anchor_keys, siblings in \
                self.parser.merges:
            if len(path) != 2 or path[0] != "services":
                continue
            replaced = sorted((anchor_keys & siblings)
                              & interesting)
            if replaced:
                self.add(
                    "DC052", line, col,
                    "service %r merges an anchor with <<: "
                    "and also defines %s: YAML merge keys "
                    "are shallow, so the service's own %s "
                    "replaces the anchored one wholesale "
                    "instead of merging into it, and every "
                    "entry that only existed in the anchor "
                    "silently disappears. Repeat the entries "
                    "you still want, or split the anchor so "
                    "the shared part is not overridden"
                    % (path[1], ", ".join(replaced),
                       replaced[0]))


def scan_text(text, filename="<stdin>"):
    """Scan compose *text* and return a list of Finding.

    A file that is not recognizably a compose file yields a
    ``DC001`` finding rather than an exception or a silent
    skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _is_compose_filename(name):
    lower = name.lower()
    return (lower.startswith(("docker-compose", "compose"))
            and lower.endswith((".yml", ".yaml")))


def _collect_paths(paths):
    """Expand directories to their compose files."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if _is_compose_filename(name):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append(
                    "docker-compose-traps: no compose files "
                    "(docker-compose*.yml, compose*.yaml) "
                    "under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "docker-compose-traps: %s: no such file or "
                "directory" % path)
    return files, errors


def _parse_code_list(text, parser, flag):
    if not text:
        return None
    codes = set()
    for part in text.split(","):
        code = part.strip().upper()
        if not code:
            continue
        if code not in RULES:
            parser.error("unknown rule code %r for %s "
                         "(see --list-rules)" % (code, flag))
        codes.add(code)
    return codes


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="docker-compose-traps",
        description="Scan Docker Compose files for traps "
                    "that nothing complains about: "
                    "privileged containers, host networking, "
                    "docker.sock mounts, database ports "
                    "published to the world, hardcoded "
                    "passwords, unpinned images, depends_on "
                    "that only waits for container start, "
                    "obsolete version keys, unquoted "
                    "restart: no, and more. It complements "
                    "hadolint and docker compose config "
                    "validation rather than replacing them. "
                    "Exit code: 0 clean (info findings "
                    "don't count), 1 warning or error "
                    "findings, 2 usage problems or "
                    "unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="compose files to scan; a "
                             "directory is scanned "
                             "recursively for "
                             "docker-compose*.yml / "
                             "compose*.yaml, and - reads "
                             "standard input")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--format", choices=("text", "json"),
                        default=None, help="output format")
    parser.add_argument(
        "--min-severity",
        choices=("error", "warning", "info"),
        default="info",
        help="only report findings at this severity or "
             "above (default: info, i.e. everything); "
             "filtered-out findings do not affect the "
             "exit code")
    parser.add_argument(
        "--select", metavar="CODES", default=None,
        help="only report these rule codes, comma-separated "
             "(e.g. --select DC005,DC017)")
    parser.add_argument(
        "--ignore", metavar="CODES", default=None,
        help="do not report these rule codes, "
             "comma-separated (e.g. --ignore DC014,DC046)")
    parser.add_argument(
        "--list-rules", action="store_true",
        help="list every rule code, slug and severity, "
             "then exit")
    parser.add_argument("--version", action="version",
                        version="docker-compose-traps " +
                        __version__)
    args = parser.parse_args(argv)
    if args.list_rules:
        for code in sorted(RULES):
            print("%s %-44s %s" % (code, RULES[code],
                                   SEVERITIES[code]))
        return 0
    if not args.paths:
        parser.error("give at least one compose file, "
                     "directory, or - for stdin")
    select = _parse_code_list(args.select, parser, "--select")
    ignore = _parse_code_list(args.ignore, parser, "--ignore")
    as_json = args.json or args.format == "json"
    min_rank = SEVERITY_RANK[args.min_severity]

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("docker-compose-traps: %s: %s"
                  % (path, exc.strerror or exc),
                  file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        for finding in found:
            if SEVERITY_RANK[finding.severity] > min_rank:
                continue
            if select is not None and \
                    finding.code not in select:
                continue
            if ignore is not None and \
                    finding.code in ignore:
                continue
            all_findings.append(finding)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if as_json:
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("docker-compose-traps: %d file(s), %d "
              "error(s), %d warning(s), %d info"
              % (scanned, counts["error"], counts["warning"],
                 counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
