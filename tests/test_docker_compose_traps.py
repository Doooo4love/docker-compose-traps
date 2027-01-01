import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from docker_compose_traps import (  # noqa: E402
    RULES, main, scan_file, scan_text)
from docker_compose_traps.cli import SEVERITIES  # noqa: E402

DIGEST = "sha256:" + "a" * 64
PINNED = "app:1.2.3@" + DIGEST


def codes(source, filename="<stdin>"):
    return [f.code for f in scan_text(source, filename=filename)]


def svc(body, name="app", top=""):
    """Wrap a service body (relative indent) in a compose file."""
    lines = [line for line in body.strip("\n").split("\n")]
    if not any(line.startswith(("image:", "build:", "extends:"))
               for line in lines):
        lines.insert(0, "image: " + PINNED)
    indented = "\n".join("    " + line if line.strip() else line
                         for line in lines)
    return "services:\n  %s:\n%s\n%s" % (name, indented, top)


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


CLEAN = """
services:
  web:
    image: app:1.2.3@DIGEST
    user: "10001:10001"
    read_only: true
    restart: unless-stopped
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      DATABASE_PASSWORD: ${DATABASE_PASSWORD:?set it}
      DEBUG: "false"
    ports:
      - "127.0.0.1:8080:80"
    depends_on:
      db:
        condition: service_healthy
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
  db:
    image: postgres:16.4@DIGEST
    read_only: true
    restart: unless-stopped
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
    volumes:
      - db-data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres"]
      interval: 5s
      timeout: 3s
      retries: 10
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
volumes:
  db-data:
""".replace("DIGEST", DIGEST)


class RuleCase(unittest.TestCase):
    def assertCode(self, code, source):
        self.assertIn(code, codes(source),
                      "%s not in %s" % (code, codes(source)))

    def assertNoCode(self, code, source):
        self.assertNotIn(code, codes(source),
                         "%s unexpectedly in %s"
                         % (code, codes(source)))


class CleanAndStructureTest(RuleCase):
    def test_clean_file_has_no_findings(self):
        self.assertEqual([], scan_text(CLEAN))

    def test_empty_file_is_invalid(self):
        self.assertCode("DC001", "")

    def test_no_services_key(self):
        self.assertCode("DC001", "networks:\n  backend:\n")

    def test_service_typo_hint(self):
        findings = scan_text("service:\n  web:\n    image: x\n")
        self.assertEqual("DC001", findings[0].code)
        self.assertIn("did you mean", findings[0].message)

    def test_services_not_a_mapping(self):
        self.assertCode("DC001", "services:\n  - web\n")

    def test_service_not_a_mapping(self):
        self.assertCode("DC001", "services:\n  web: nginx\n")

    def test_service_without_image_or_build(self):
        self.assertCode(
            "DC001", "services:\n  web:\n    restart: always\n")

    def test_build_only_service_is_fine(self):
        self.assertNoCode("DC001", svc("build: ."))

    def test_extends_only_service_is_fine(self):
        self.assertNoCode("DC001", svc("extends: base"))

    def test_tab_indentation(self):
        self.assertCode(
            "DC002",
            "services:\n  web:\n\timage: " + PINNED + "\n")

    def test_spaces_are_not_tabs(self):
        self.assertNoCode("DC002", CLEAN)

    def test_duplicate_key(self):
        self.assertCode("DC003", svc(
            "image: app:1\nimage: app:2"))

    def test_duplicate_environment_key(self):
        self.assertCode("DC003", svc(
            "environment:\n  A: \"1\"\n  A: \"2\""))

    def test_same_key_in_different_services_is_fine(self):
        self.assertNoCode("DC003", CLEAN)

    def test_obsolete_version(self):
        self.assertCode("DC004", 'version: "3.8"\n' + CLEAN)

    def test_no_version_key(self):
        self.assertNoCode("DC004", CLEAN)

    def test_rules_and_severities_agree(self):
        self.assertEqual(set(RULES), set(SEVERITIES))
        self.assertEqual(54, len(RULES))

    def test_finding_str_and_dict(self):
        finding = scan_text('version: "3"\n' + CLEAN)[0]
        self.assertIn("DC004", str(finding))
        self.assertEqual("DC004", finding.as_dict()["code"])


class IsolationTest(RuleCase):
    def test_privileged(self):
        self.assertCode("DC005", svc("privileged: true"))

    def test_privileged_false(self):
        self.assertNoCode("DC005", svc("privileged: false"))

    def test_privileged_quoted_true_is_not_boolean(self):
        self.assertNoCode("DC005", svc('privileged: "true"'))

    def test_host_network(self):
        self.assertCode("DC006", svc("network_mode: host"))

    def test_bridge_network(self):
        self.assertNoCode("DC006", svc("network_mode: bridge"))

    def test_host_namespaces(self):
        for key in ("pid", "ipc", "cgroupns", "userns_mode"):
            self.assertCode("DC007", svc(key + ": host"))

    def test_shareable_ipc_is_fine(self):
        self.assertNoCode("DC007", svc("ipc: shareable"))

    def test_cap_sys_admin_is_error(self):
        findings = [f for f in scan_text(svc(
            "cap_add:\n  - SYS_ADMIN")) if f.code == "DC008"]
        self.assertEqual("error", findings[0].severity)

    def test_dangerous_caps(self):
        for cap in ("ALL", "NET_ADMIN", "NET_RAW"):
            self.assertCode("DC008", svc("cap_add:\n  - " + cap))

    def test_cap_chown_is_fine(self):
        self.assertNoCode("DC008", svc("cap_add:\n  - CHOWN"))

    def test_cap_net_bind_service_is_fine(self):
        self.assertNoCode(
            "DC008", svc("cap_add:\n  - NET_BIND_SERVICE"))

    def test_cap_drop_all_is_fine(self):
        self.assertNoCode("DC008", svc("cap_drop:\n  - ALL"))

    def test_unconfined_security_opts(self):
        for opt in ("seccomp=unconfined", "apparmor=unconfined",
                    "label:disable"):
            self.assertCode("DC009", svc(
                "security_opt:\n  - " + opt))

    def test_no_new_privileges_is_fine(self):
        self.assertNoCode("DC009", svc(
            "security_opt:\n  - no-new-privileges:true"))

    def test_root_and_nonroot_users(self):
        self.assertCode("DC025", svc("user: root"))
        self.assertCode("DC025", svc('user: "0:0"'))
        self.assertNoCode("DC025", svc('user: "10001"'))
        self.assertNoCode("DC025", svc("user: appuser"))

    def test_underscore_service_name(self):
        self.assertCode("DC040", svc("restart: always",
                                     name="legacy_app"))

    def test_hyphen_service_name(self):
        self.assertNoCode("DC040", svc("restart: always",
                                       name="legacy-app"))


class ImageTest(RuleCase):
    def test_untagged_and_latest_images(self):
        self.assertCode("DC013", svc("image: postgres"))
        self.assertCode("DC013", svc("image: postgres:latest"))
        self.assertCode("DC013", svc(
            "image: localhost:5000/myapp"))

    def test_tagged_image_is_not_unpinned(self):
        self.assertNoCode("DC013", svc("image: postgres:16.4"))

    def test_interpolated_latest_default(self):
        self.assertCode("DC013", svc(
            "image: myapp:${TAG:-latest}"))

    def test_interpolated_tag(self):
        self.assertNoCode("DC013", svc("image: myapp:${TAG:?}"))

    def test_tag_without_digest_is_info(self):
        findings = [f for f in scan_text(svc(
            "image: postgres:16.4")) if f.code == "DC014"]
        self.assertEqual("info", findings[0].severity)

    def test_digest_pinned_image(self):
        self.assertNoCode("DC014", svc("image: " + PINNED))
        self.assertNoCode("DC013", svc("image: " + PINNED))

    def test_latest_does_not_also_report_digest(self):
        self.assertNoCode("DC014", svc("image: postgres:latest"))

    def test_pull_policy_always(self):
        self.assertCode("DC038", svc("pull_policy: always"))

    def test_pull_policy_if_not_present(self):
        self.assertNoCode("DC038", svc(
            "pull_policy: if_not_present"))

    def test_pull_policy_always_with_digest(self):
        self.assertCode("DC038", svc(
            "image: " + PINNED + "\npull_policy: always"))


class SecretTest(RuleCase):
    def test_hardcoded_secrets(self):
        self.assertCode("DC015", svc(
            "environment:\n  POSTGRES_PASSWORD: hunter2"))
        self.assertCode("DC015", svc(
            "environment:\n  - API_KEY=abc123"))
        self.assertCode("DC015", svc(
            "environment:\n  AUTH_TOKEN: abc123"))

    def test_secret_from_guarded_interpolation(self):
        self.assertNoCode("DC015", svc(
            "environment:\n  API_KEY: ${API_KEY:?set it}"))

    def test_password_file_is_fine(self):
        self.assertNoCode("DC015", svc(
            "environment:\n  POSTGRES_PASSWORD_FILE: "
            "/run/secrets/pw"))

    def test_non_secret_literal_is_fine(self):
        self.assertNoCode("DC015", svc(
            "environment:\n  LOG_LEVEL: debug"))

    def test_empty_secret_value(self):
        self.assertNoCode("DC015", svc(
            "environment:\n  API_KEY: \"\""))

    def test_passthrough_secret_name(self):
        self.assertNoCode("DC015", svc(
            "environment:\n  - API_KEY"))

    def test_secret_build_arg_map(self):
        self.assertCode("DC016", svc(
            "build:\n  context: .\n  args:\n"
            "    NPM_TOKEN: ${NPM_TOKEN}"))

    def test_secret_build_arg_list(self):
        self.assertCode("DC016", svc(
            "build:\n  context: .\n  args:\n"
            "    - GITHUB_TOKEN"))

    def test_plain_build_arg_is_fine(self):
        self.assertNoCode("DC016", svc(
            "build:\n  context: .\n  args:\n"
            "    VERSION: \"1.2.3\""))

    def test_secret_empty_default(self):
        self.assertCode("DC030", svc(
            "environment:\n  API_KEY: ${API_KEY:-}"))

    def test_secret_literal_default(self):
        self.assertCode("DC030", svc(
            "environment:\n  API_KEY: ${API_KEY:-changeme}"))

    def test_non_secret_default_is_fine(self):
        self.assertNoCode("DC030", svc(
            "environment:\n  LOG_LEVEL: ${LOG_LEVEL:-info}"))

    def test_secret_unguarded(self):
        self.assertCode("DC031", svc(
            "environment:\n  API_KEY: ${API_KEY}"))

    def test_secret_bare_dollar_unguarded(self):
        self.assertCode("DC031", svc(
            "environment:\n  - API_KEY=$API_KEY"))

    def test_secret_guarded(self):
        self.assertNoCode("DC031", svc(
            "environment:\n  API_KEY: ${API_KEY:?required}"))
        self.assertNoCode("DC030", svc(
            "environment:\n  API_KEY: ${API_KEY:?required}"))

    def test_boolean_env_values(self):
        self.assertCode("DC032", svc(
            "environment:\n  DEBUG: yes"))
        self.assertCode("DC032", svc(
            "environment:\n  COUNTRY: no"))
        self.assertCode("DC032", svc(
            "environment:\n  FEATURE: on"))

    def test_quoted_boolean_env(self):
        self.assertNoCode("DC032", svc(
            'environment:\n  DEBUG: "yes"'))

    def test_list_form_boolean_env_is_string(self):
        self.assertNoCode("DC032", svc(
            "environment:\n  - DEBUG=yes"))

    def test_true_env_value(self):
        self.assertNoCode("DC032", svc(
            "environment:\n  DEBUG: true"))

    def test_tls_reject_unauthorized_zero(self):
        self.assertCode("DC051", svc(
            'environment:\n  NODE_TLS_REJECT_UNAUTHORIZED: "0"'))

    def test_tls_reject_unauthorized_one(self):
        self.assertNoCode("DC051", svc(
            'environment:\n  NODE_TLS_REJECT_UNAUTHORIZED: "1"'))

    def test_git_ssl_no_verify(self):
        self.assertCode("DC051", svc(
            "environment:\n  - GIT_SSL_NO_VERIFY=1"))

    def test_git_ssl_verify_on(self):
        self.assertNoCode("DC051", svc(
            "environment:\n  - GIT_SSL_NO_VERIFY=0"))

    def test_insecure_command_flag(self):
        self.assertCode("DC051", svc(
            'command: ["server", "--insecure"]'))

    def test_traefik_insecure_api(self):
        self.assertCode("DC051", svc(
            "command: --api.insecure=true"))

    def test_secure_command(self):
        self.assertNoCode("DC051", svc(
            'command: ["server", "--tls"]'))


class PortTest(RuleCase):
    def test_database_ports_published(self):
        self.assertCode("DC017", svc('ports:\n  - "5432:5432"'))
        self.assertCode("DC017", svc('ports:\n  - "16379:6379"'))
        self.assertCode("DC017", svc(
            'ports:\n  - "27017:27017"'))

    def test_docker_daemon_port_is_error(self):
        findings = [f for f in scan_text(svc(
            'ports:\n  - "2375:2375"')) if f.code == "DC017"]
        self.assertEqual("error", findings[0].severity)

    def test_database_port_loopback_only(self):
        self.assertNoCode("DC017", svc(
            'ports:\n  - "127.0.0.1:5432:5432"'))

    def test_database_port_not_published(self):
        self.assertNoCode("DC017", svc('expose:\n  - "5432"'))

    def test_database_container_port_only(self):
        self.assertNoCode("DC017", svc('ports:\n  - "5432"'))

    def test_database_port_long_syntax(self):
        self.assertCode("DC017", svc(
            "ports:\n  - target: 3306\n    published: 3306"))

    def test_database_port_long_syntax_loopback(self):
        self.assertNoCode("DC017", svc(
            "ports:\n  - target: 3306\n    published: 3306\n"
            "    host_ip: 127.0.0.1"))

    def test_explicit_all_interfaces(self):
        self.assertCode("DC018", svc(
            'ports:\n  - "0.0.0.0:8080:80"'))
        self.assertCode("DC018", svc(
            'ports:\n  - "[::]:8080:80"'))

    def test_loopback_bind(self):
        self.assertNoCode("DC018", svc(
            'ports:\n  - "127.0.0.1:8080:80"'))

    def test_implicit_bind_is_not_dc018(self):
        self.assertNoCode("DC018", svc('ports:\n  - "8080:80"'))

    def test_expose_without_ports(self):
        self.assertCode("DC024", svc('expose:\n  - "9000"'))

    def test_expose_with_ports(self):
        self.assertNoCode("DC024", svc(
            'expose:\n  - "9000"\nports:\n  - "127.0.0.1:9000:9000"'))

    def test_duplicate_host_port_two_services(self):
        source = ("services:\n"
                  "  a:\n    image: " + PINNED + "\n"
                  "    ports: [\"8080:80\"]\n"
                  "  b:\n    image: " + PINNED + "\n"
                  "    ports: [\"8080:81\"]\n")
        self.assertCode("DC041", source)

    def test_duplicate_host_port_same_service(self):
        self.assertCode("DC041", svc(
            'ports:\n  - "8080:80"\n  - "8080:81"'))

    def test_same_port_tcp_and_udp(self):
        self.assertNoCode("DC041", svc(
            'ports:\n  - "5353:53/tcp"\n  - "5353:53/udp"'))

    def test_same_port_different_loopback_ips(self):
        self.assertNoCode("DC041", svc(
            'ports:\n  - "127.0.0.1:8080:80"\n'
            '  - "127.0.0.2:8080:80"'))

    def test_wildcard_and_loopback_same_port_conflict(self):
        self.assertCode("DC041", svc(
            'ports:\n  - "8080:80"\n  - "127.0.0.1:8080:81"'))

    def test_wide_port_range(self):
        self.assertCode("DC042", svc(
            'ports:\n  - "10000-10200:10000-10200"'))

    def test_narrow_port_range(self):
        self.assertNoCode("DC042", svc(
            'ports:\n  - "8000-8009:8000-8009"'))

    def test_exactly_100_port_range(self):
        self.assertNoCode("DC042", svc(
            'ports:\n  - "8000-8099:8000-8099"'))

    def test_unquoted_sexagesimal_ports(self):
        self.assertCode("DC043", svc("ports:\n  - 22:22"))
        self.assertCode("DC043", svc("ports:\n  - 53:53"))

    def test_quoted_low_port(self):
        self.assertNoCode("DC043", svc('ports:\n  - "22:22"'))

    def test_unquoted_normal_port(self):
        self.assertNoCode("DC043", svc("ports:\n  - 8080:80"))

    def test_network_mode_service_with_ports(self):
        self.assertCode("DC049", svc(
            'network_mode: "service:db"\nports:\n  - "8080:80"'))

    def test_network_mode_service_without_ports(self):
        self.assertNoCode("DC049", svc(
            'network_mode: "service:db"'))

    def test_network_mode_host_ports_not_dc049(self):
        self.assertNoCode("DC049", svc(
            'network_mode: host\nports:\n  - "8080:80"'))


class VolumeTest(RuleCase):
    def test_docker_sock_mount(self):
        self.assertCode("DC010", svc(
            "volumes:\n  - /var/run/docker.sock:"
            "/var/run/docker.sock"))

    def test_docker_sock_long_syntax(self):
        self.assertCode("DC010", svc(
            "volumes:\n  - type: bind\n"
            "    source: /run/docker.sock\n"
            "    target: /run/docker.sock"))

    def test_named_volume(self):
        self.assertNoCode("DC010", svc(
            "volumes:\n  - data:/data"))
        self.assertNoCode("DC011", svc(
            "volumes:\n  - data:/data"))

    def test_etc_mount_read_write_is_error(self):
        findings = [f for f in scan_text(svc(
            "volumes:\n  - /etc:/host-etc"))
            if f.code == "DC011"]
        self.assertEqual("error", findings[0].severity)

    def test_etc_mount_read_only_is_warning(self):
        findings = [f for f in scan_text(svc(
            "volumes:\n  - /etc:/host-etc:ro"))
            if f.code == "DC011"]
        self.assertEqual("warning", findings[0].severity)

    def test_sensitive_mounts(self):
        self.assertCode("DC011", svc("volumes:\n  - /:/host"))
        self.assertCode("DC011", svc(
            "volumes:\n  - /home/deploy:/home/deploy"))
        self.assertCode("DC011", svc(
            "volumes:\n  - /var/lib/docker:/docker"))

    def test_specific_etc_subdir_read_only(self):
        self.assertNoCode("DC011", svc(
            "volumes:\n  - /etc/ssl/certs:/certs:ro"))

    def test_relative_bind_mount(self):
        self.assertNoCode("DC011", svc(
            "volumes:\n  - ./data:/data"))

    def test_volumes_from(self):
        self.assertCode("DC047", svc("volumes_from:\n  - db"))

    def test_no_volumes_from(self):
        self.assertNoCode("DC047", svc("volumes:\n  - data:/data"))

    def test_whole_dev_device(self):
        self.assertCode("DC012", svc("devices:\n  - /dev:/dev"))

    def test_device_cgroup_rules_all(self):
        self.assertCode("DC012", svc(
            "device_cgroup_rules:\n  - 'a *:* rwm'"))

    def test_specific_device(self):
        self.assertNoCode("DC012", svc(
            "devices:\n  - /dev/kvm:/dev/kvm"))

    def test_specific_cgroup_rule(self):
        self.assertNoCode("DC012", svc(
            "device_cgroup_rules:\n  - 'c 10:232 rwm'"))


class LifecycleTest(RuleCase):
    def test_unquoted_restart_no_and_off(self):
        self.assertCode("DC027", svc("restart: no"))
        self.assertCode("DC027", svc("restart: off"))

    def test_quoted_restart_no(self):
        self.assertNoCode("DC027", svc('restart: "no"'))

    def test_restart_always(self):
        self.assertNoCode("DC027", svc("restart: always"))
        self.assertNoCode("DC028", svc("restart: always"))

    def test_on_failure_unbounded(self):
        self.assertCode("DC028", svc("restart: on-failure"))

    def test_on_failure_capped(self):
        self.assertNoCode("DC028", svc("restart: on-failure:5"))

    def test_missing_restart_with_ports(self):
        self.assertCode("DC029", svc('ports:\n  - "8080:80"'))

    def test_missing_restart_without_ports(self):
        self.assertNoCode("DC029", svc("command: [\"job\"]"))

    def test_restart_set_with_ports(self):
        self.assertNoCode("DC029", svc(
            'restart: unless-stopped\nports:\n  - "8080:80"'))

    def test_shell_form_commands(self):
        self.assertCode("DC026", svc(
            'command: sh -c "python app.py"'))
        self.assertCode("DC026", svc(
            'entrypoint: ["/bin/bash", "-c", "run.sh"]'))

    def test_plain_string_command(self):
        self.assertNoCode("DC026", svc("command: python app.py"))

    def test_exec_form_command(self):
        self.assertNoCode("DC026", svc(
            'command: ["python", "app.py"]'))

    def test_database_without_healthcheck(self):
        self.assertCode("DC021", svc("image: postgres:16.4",
                                     name="db"))

    def test_database_with_healthcheck(self):
        self.assertNoCode("DC021", svc(
            "image: postgres:16.4\nhealthcheck:\n"
            "  test: [\"CMD\", \"pg_isready\"]", name="db"))

    def test_app_without_healthcheck(self):
        self.assertNoCode("DC021", svc("restart: always"))

    def test_healthcheck_disabled(self):
        self.assertCode("DC050", svc(
            'healthcheck:\n  test: ["NONE"]'))
        self.assertCode("DC050", svc(
            "healthcheck:\n  disable: true"))

    def test_healthcheck_real_test(self):
        self.assertNoCode("DC050", svc(
            'healthcheck:\n  test: ["CMD", "curl", "-f", '
            '"http://localhost"]'))

    def test_short_stop_grace_for_database(self):
        self.assertCode("DC045", svc(
            "image: postgres:16.4\nstop_grace_period: 2s",
            name="db"))
        self.assertCode("DC045", svc(
            "image: mysql:8.4\nstop_grace_period: 500ms",
            name="db"))

    def test_long_stop_grace_for_database(self):
        self.assertNoCode("DC045", svc(
            "image: postgres:16.4\nstop_grace_period: 1m30s",
            name="db"))

    def test_short_stop_grace_for_app(self):
        self.assertNoCode("DC045", svc(
            "stop_grace_period: 2s"))

    def test_stdin_open_and_tty(self):
        self.assertCode("DC054", svc(
            "stdin_open: true\ntty: true"))

    def test_only_one_of_stdin_open_and_tty(self):
        self.assertNoCode("DC054", svc("tty: true"))
        self.assertNoCode("DC054", svc("stdin_open: true"))

    def test_read_only_not_set(self):
        self.assertCode("DC046", svc("restart: always"))

    def test_read_only_set(self):
        self.assertNoCode("DC046", svc("read_only: true"))


class MiscTest(RuleCase):
    def test_container_name(self):
        self.assertCode("DC022", svc("container_name: myapp"))

    def test_no_container_name(self):
        self.assertNoCode("DC022", svc("restart: always"))

    def test_links(self):
        self.assertCode("DC023", svc("links:\n  - db"))

    def test_no_links(self):
        self.assertNoCode("DC023", svc("restart: always"))

    def test_logging_driver_none(self):
        self.assertCode("DC034", svc(
            "logging:\n  driver: none"))
        self.assertNoCode("DC033", svc(
            "logging:\n  driver: none"))

    def test_logging_without_rotation(self):
        self.assertCode("DC033", svc("restart: always"))

    def test_logging_with_rotation(self):
        self.assertNoCode("DC033", svc(
            "logging:\n  driver: json-file\n  options:\n"
            "    max-size: \"10m\""))

    def test_logging_journald(self):
        self.assertNoCode("DC033", svc(
            "logging:\n  driver: journald"))

    def test_deprecated_resource_keys(self):
        self.assertCode("DC035", svc("mem_limit: 512m"))
        self.assertCode("DC035", svc("cpu_shares: 512"))

    def test_deploy_resource_limits(self):
        self.assertNoCode("DC035", svc(
            "deploy:\n  resources:\n    limits:\n"
            "      memory: 512M"))

    def test_cpus_is_not_deprecated(self):
        self.assertNoCode("DC035", svc("cpus: 0.5"))

    def test_swarm_only_deploy_options(self):
        self.assertCode("DC036", svc(
            "deploy:\n  placement:\n    constraints:\n"
            "      - node.role == manager"))
        self.assertCode("DC036", svc(
            "deploy:\n  update_config:\n    parallelism: 1"))

    def test_deploy_replicas_is_fine(self):
        self.assertNoCode("DC036", svc(
            "deploy:\n  replicas: 3"))

    def test_extends(self):
        self.assertCode("DC039", svc(
            "image: " + PINNED + "\nextends: base"))

    def test_no_extends(self):
        self.assertNoCode("DC039", svc("restart: always"))

    def test_static_ip_without_subnet(self):
        self.assertCode("DC037", svc(
            "networks:\n  backend:\n"
            "    ipv4_address: 172.28.0.10",
            top="networks:\n  backend:\n"))

    def test_static_ip_with_subnet(self):
        self.assertNoCode("DC037", svc(
            "networks:\n  backend:\n"
            "    ipv4_address: 172.28.0.10",
            top="networks:\n  backend:\n    ipam:\n"
                "      config:\n        - subnet: 172.28.0.0/16\n"))

    def test_secret_and_config_files_on_disk(self):
        self.assertCode("DC044", svc(
            "restart: always",
            top="secrets:\n  pw:\n    file: ./pw.txt\n"))
        self.assertCode("DC044", svc(
            "restart: always",
            top="configs:\n  cfg:\n    file: ./cfg.txt\n"))

    def test_secret_from_environment(self):
        self.assertNoCode("DC044", svc(
            "restart: always",
            top="secrets:\n  pw:\n    environment: PW\n"))

    def test_external_secret(self):
        self.assertNoCode("DC044", svc(
            "restart: always",
            top="secrets:\n  pw:\n    external: true\n"))

    def test_dangerous_sysctl_ip_forward(self):
        self.assertCode("DC053", svc(
            "sysctls:\n  - net.ipv4.ip_forward=1"))

    def test_dangerous_sysctl_map_form(self):
        self.assertCode("DC053", svc(
            "sysctls:\n  kernel.shmmax: 68719476736"))

    def test_harmless_sysctl(self):
        self.assertNoCode("DC053", svc(
            "sysctls:\n  - net.core.somaxconn=1024"))

    def test_ip_forward_off(self):
        self.assertNoCode("DC053", svc(
            "sysctls:\n  - net.ipv4.ip_forward=0"))


class DependsGraphTest(RuleCase):
    def two_services(self, web_extra, db_extra=""):
        return ("services:\n"
                "  web:\n    image: " + PINNED + "\n" + web_extra +
                "  db:\n    image: postgres:16.4@" + DIGEST +
                "\n" + db_extra)

    def test_depends_short_form_on_database(self):
        self.assertCode("DC019", self.two_services(
            "    depends_on:\n      - db\n"))

    def test_depends_started_condition(self):
        self.assertCode("DC019", self.two_services(
            "    depends_on:\n      db:\n"
            "        condition: service_started\n"))

    def test_depends_healthy_with_healthcheck(self):
        source = self.two_services(
            "    depends_on:\n      db:\n"
            "        condition: service_healthy\n",
            "    healthcheck:\n"
            "      test: [\"CMD\", \"pg_isready\"]\n")
        self.assertNoCode("DC019", source)
        self.assertNoCode("DC020", source)

    def test_depends_healthy_without_healthcheck(self):
        self.assertCode("DC020", self.two_services(
            "    depends_on:\n      db:\n"
            "        condition: service_healthy\n"))

    def test_depends_on_plain_service_short_form(self):
        source = ("services:\n"
                  "  web:\n    image: " + PINNED + "\n"
                  "    depends_on: [api]\n"
                  "  api:\n    image: " + PINNED + "\n")
        self.assertNoCode("DC019", source)

    def test_depends_on_healthchecked_service_short_form(self):
        source = ("services:\n"
                  "  web:\n    image: " + PINNED + "\n"
                  "    depends_on: [api]\n"
                  "  api:\n    image: " + PINNED + "\n"
                  "    healthcheck:\n"
                  "      test: [\"CMD\", \"true\"]\n")
        self.assertCode("DC019", source)

    def test_depends_cycle(self):
        source = ("services:\n"
                  "  a:\n    image: " + PINNED + "\n"
                  "    depends_on: [b]\n"
                  "  b:\n    image: " + PINNED + "\n"
                  "    depends_on: [a]\n")
        self.assertCode("DC048", source)

    def test_depends_self_cycle(self):
        self.assertCode("DC048", svc("depends_on: [app]"))

    def test_depends_chain_no_cycle(self):
        source = ("services:\n"
                  "  a:\n    image: " + PINNED + "\n"
                  "    depends_on: [b]\n"
                  "  b:\n    image: " + PINNED + "\n"
                  "    depends_on: [c]\n"
                  "  c:\n    image: " + PINNED + "\n")
        self.assertNoCode("DC048", source)

    def test_depends_on_unknown_service(self):
        self.assertNoCode("DC019", svc("depends_on: [ghost]"))
        self.assertNoCode("DC020", svc(
            "depends_on:\n  ghost:\n"
            "    condition: service_healthy"))


class MergeKeyTest(RuleCase):
    def test_merge_replaces_environment(self):
        source = ("x-defaults: &defaults\n"
                  "  environment:\n    LOG_LEVEL: info\n"
                  "services:\n  web:\n"
                  "    <<: *defaults\n"
                  "    image: " + PINNED + "\n"
                  "    environment:\n      DEBUG: \"true\"\n")
        self.assertCode("DC052", source)

    def test_merge_without_overlap(self):
        source = ("x-defaults: &defaults\n"
                  "  restart: unless-stopped\n"
                  "services:\n  web:\n"
                  "    <<: *defaults\n"
                  "    image: " + PINNED + "\n"
                  "    environment:\n      DEBUG: \"true\"\n")
        self.assertNoCode("DC052", source)

    def test_merge_environment_inherited_only(self):
        source = ("x-defaults: &defaults\n"
                  "  environment:\n    LOG_LEVEL: info\n"
                  "services:\n  web:\n"
                  "    <<: *defaults\n"
                  "    image: " + PINNED + "\n")
        self.assertNoCode("DC052", source)

    def test_merge_replaces_ports(self):
        source = ("x-defaults: &defaults\n"
                  "  ports: [\"8080:80\"]\n"
                  "services:\n  web:\n"
                  "    <<: *defaults\n"
                  "    image: " + PINNED + "\n"
                  "    ports: [\"9090:90\"]\n")
        self.assertCode("DC052", source)


class ParserShapeTest(RuleCase):
    def test_comment_is_not_flagged(self):
        self.assertNoCode("DC005", svc(
            "# privileged: true would be bad\n"
            "restart: always"))

    def test_trailing_comment(self):
        self.assertCode("DC005", svc(
            "privileged: true # temporary, honest"))

    def test_hash_inside_quoted_value(self):
        self.assertNoCode("DC015", svc(
            'environment:\n  GREETING: "hello # world"'))

    def test_flow_environment_map(self):
        self.assertCode("DC015", svc(
            "environment: {API_KEY: abc123}"))

    def test_flow_ports_list(self):
        self.assertCode("DC017", svc(
            'ports: ["5432:5432"]'))

    def test_flow_cap_add(self):
        self.assertCode("DC008", svc("cap_add: [SYS_ADMIN]"))

    def test_sequence_at_key_indent(self):
        source = ("services:\n  web:\n    image: " + PINNED +
                  "\n    ports:\n    - \"5432:5432\"\n")
        self.assertCode("DC017", source)

    def test_block_scalar_command_not_parsed_as_keys(self):
        source = svc(
            "command: |\n  echo starting\n"
            "  privileged: true\nrestart: always")
        self.assertNoCode("DC005", source)

    def test_block_scalar_entrypoint_script(self):
        source = svc(
            "entrypoint: >\n  /bin/sh -c \"exec app\"\n"
            "restart: always")
        self.assertNoCode("DC003", source)

    def test_anchor_on_scalar(self):
        source = ("x-image: &img " + PINNED + "\n"
                  "services:\n  web:\n    image: *img\n")
        self.assertNoCode("DC013", source)
        self.assertNoCode("DC014", source)

    def test_quoted_keys(self):
        source = ('services:\n  "web":\n    "image": ' +
                  PINNED + "\n")
        self.assertNoCode("DC001", source)

    def test_document_marker(self):
        self.assertNoCode("DC001", "---\n" + CLEAN)

    def test_crlf_line_endings(self):
        self.assertEqual([], scan_text(
            CLEAN.replace("\n", "\r\n")))

    def test_long_syntax_volume_read_only(self):
        findings = [f for f in scan_text(svc(
            "volumes:\n  - type: bind\n    source: /etc\n"
            "    target: /host-etc\n    read_only: true"))
            if f.code == "DC011"]
        self.assertEqual("warning", findings[0].severity)

    def test_environment_list_with_equals_in_value(self):
        self.assertNoCode("DC015", svc(
            "environment:\n  - DATABASE_URL=postgres://h/db?x=1"))

    def test_labels_with_dots_and_slashes(self):
        self.assertNoCode("DC001", svc(
            "labels:\n  com.example.team: platform\n"
            "restart: always"))

    def test_findings_sorted_by_line(self):
        findings = scan_text(svc(
            "privileged: true\nimage: app:latest"))
        lines = [f.line for f in findings]
        self.assertEqual(sorted(lines), lines)

    def test_example_file_triggers_most_rules(self):
        path = os.path.join(os.path.dirname(__file__), "..",
                            "examples", "docker-compose.yml")
        found = {f.code for f in scan_file(path)}
        self.assertEqual(50, len(found))
        self.assertEqual(
            {"DC001", "DC002", "DC003", "DC048"},
            set(RULES) - found)


class CliTest(unittest.TestCase):
    def write(self, directory, name, text):
        path = os.path.join(directory, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "docker-compose.yml", CLEAN)
            rc, out, _err = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_warning_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "docker-compose.yml",
                              svc("image: app:latest"))
            rc, out, _err = run_cli([path])
        self.assertEqual(1, rc)
        self.assertIn("DC013", out)

    def test_info_only_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "docker-compose.yml",
                              svc("image: app:1.2.3"))
            rc, out, _err = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("DC014", out)

    def test_missing_file_exit_two(self):
        rc, _out, err = run_cli(["/nonexistent/compose.yml"])
        self.assertEqual(2, rc)
        self.assertIn("no such file", err)

    def test_no_paths_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(2, ctx.exception.code)

    def test_stdin(self):
        rc, out, _err = run_cli(["-"], stdin_text=CLEAN)
        self.assertEqual(0, rc)
        self.assertIn("1 file(s)", out)

    def test_stdin_findings(self):
        rc, out, _err = run_cli(
            ["-"], stdin_text=svc("privileged: true"))
        self.assertEqual(1, rc)
        self.assertIn("<stdin>", out)
        self.assertIn("DC005", out)

    def test_json_output(self):
        rc, out, _err = run_cli(
            ["--json", "-"],
            stdin_text=svc("privileged: true"))
        payload = json.loads(out)
        self.assertEqual(1, rc)
        self.assertEqual(1, payload["files"])
        self.assertGreaterEqual(payload["summary"]["error"], 1)
        codes_found = {f["code"] for f in payload["findings"]}
        self.assertIn("DC005", codes_found)

    def test_format_json(self):
        _rc, out, _err = run_cli(
            ["--format", "json", "-"], stdin_text=CLEAN)
        self.assertEqual([], json.loads(out)["findings"])

    def test_format_text(self):
        rc, out, _err = run_cli(
            ["--format", "text", "-"], stdin_text=CLEAN)
        self.assertEqual(0, rc)
        self.assertIn("docker-compose-traps:", out)

    def test_min_severity_error_filters(self):
        rc, out, _err = run_cli(
            ["--min-severity", "error", "-"],
            stdin_text=svc("image: app:latest"))
        self.assertEqual(0, rc)
        self.assertNotIn("DC013", out)

    def test_min_severity_warning_keeps_warning(self):
        rc, out, _err = run_cli(
            ["--min-severity", "warning", "-"],
            stdin_text=svc("image: app:latest"))
        self.assertEqual(1, rc)
        self.assertIn("DC013", out)
        self.assertNotIn("DC046", out)

    def test_select(self):
        rc, out, _err = run_cli(
            ["--select", "DC005", "-"],
            stdin_text=svc("privileged: true\n"
                           "image: app:latest"))
        self.assertEqual(1, rc)
        self.assertIn("DC005", out)
        self.assertNotIn("DC013", out)

    def test_select_multiple(self):
        _rc, out, _err = run_cli(
            ["--select", "DC005,DC013", "-"],
            stdin_text=svc("privileged: true\n"
                           "image: app:latest"))
        self.assertIn("DC005", out)
        self.assertIn("DC013", out)

    def test_ignore(self):
        rc, out, _err = run_cli(
            ["--ignore", "DC013,DC033,DC046", "-"],
            stdin_text=svc("image: app:latest"))
        self.assertEqual(0, rc)
        self.assertNotIn("DC013", out)

    def test_unknown_select_code_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--select", "DC999", "-"],
                    stdin_text=CLEAN)
        self.assertEqual(2, ctx.exception.code)

    def test_unknown_ignore_code_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--ignore", "XX001", "-"],
                    stdin_text=CLEAN)
        self.assertEqual(2, ctx.exception.code)

    def test_list_rules(self):
        rc, out, _err = run_cli(["--list-rules"])
        self.assertEqual(0, rc)
        lines = [line for line in out.splitlines() if line]
        self.assertEqual(54, len(lines))
        self.assertIn("DC001", lines[0])
        self.assertIn("invalid-compose-structure", lines[0])

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(0, ctx.exception.code)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "docker-compose.yml",
                       svc("privileged: true"))
            self.write(tmp, "sub/compose.yaml", CLEAN)
            self.write(tmp, "notes.txt",
                       svc("privileged: true"))
            rc, out, _err = run_cli([tmp])
        self.assertEqual(1, rc)
        self.assertIn("2 file(s)", out)
        self.assertEqual(1, out.count("DC005"))

    def test_directory_without_compose_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "readme.md", "hello")
            rc, _out, err = run_cli([tmp])
        self.assertEqual(2, rc)
        self.assertIn("no compose files", err)

    def test_multiple_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = self.write(tmp, "docker-compose.yml", CLEAN)
            second = self.write(tmp, "compose.yml", CLEAN)
            rc, out, _err = run_cli([first, second])
        self.assertEqual(0, rc)
        self.assertIn("2 file(s)", out)

    def test_explicit_file_any_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "stack.txt",
                              svc("privileged: true"))
            rc, out, _err = run_cli([path])
        self.assertEqual(1, rc)
        self.assertIn("DC005", out)

    def test_summary_counts(self):
        _rc, out, _err = run_cli(
            ["-"], stdin_text=svc("privileged: true"))
        self.assertRegex(
            out, r"docker-compose-traps: 1 file\(s\), "
                 r"\d+ error\(s\), \d+ warning\(s\), \d+ info")


if __name__ == "__main__":
    unittest.main()
