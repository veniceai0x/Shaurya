from __future__ import annotations

import unittest

from tests.helpers import rule_ids, scan_files


class CheckTests(unittest.TestCase):
    def test_secret_findings_are_redacted(self) -> None:
        aws_key = "AKIA" + "ABCDEFGHIJKLMNOP"
        github_token = "ghp_" + "a" * 36
        private_header = "-----BEGIN " + "PRIVATE KEY-----"
        result = scan_files(
            {
                "credentials.txt": (
                    f'aws = "{aws_key}"\n'
                    f'github = "{github_token}"\n'
                    f"{private_header}\n"
                )
            }
        )
        secret_findings = [
            finding for finding in result.findings if finding.rule.category == "secrets"
        ]
        self.assertEqual(
            {finding.rule_id for finding in secret_findings},
            {"secret.aws_access_key", "secret.github_token", "secret.private_key"},
        )
        for finding in secret_findings:
            self.assertIn("[REDACTED]", finding.evidence)
            self.assertNotIn(aws_key, finding.evidence)
            self.assertNotIn(github_token, finding.evidence)

    def test_generic_credentials_are_redacted_and_placeholders_are_ignored(self) -> None:
        value = "correct" + "-horse-" + "battery"
        result = scan_files({"config.yaml": f'password: "{value}"\n'})
        generic = [finding for finding in result.findings if finding.rule_id == "secret.generic_credential"]
        self.assertEqual(len(generic), 1)
        self.assertNotIn(value, generic[0].evidence)
        self.assertIn("[REDACTED]", generic[0].evidence)
        placeholders = scan_files(
            {
                "config.yaml": (
                    'password: "your-password-here"\n'
                    'api_key: "example-example-example"\n'
                )
            }
        )
        self.assertNotIn("secret.generic_credential", rule_ids(placeholders))

    def test_non_secret_findings_also_redact_credentials(self) -> None:
        value = "correct" + "-horse-" + "battery"
        result = scan_files({"app.py": f'DEBUG = True # password = "{value}"\n'})
        debug = next(finding for finding in result.findings if finding.rule_id == "source.debug_enabled")
        self.assertNotIn(value, debug.evidence)
        self.assertIn("[REDACTED]", debug.evidence)

    def test_source_checks(self) -> None:
        result = scan_files(
            {
                "app.py": (
                    "DEBUG = True\n"
                    "verify = False\n"
                    "hashlib.md5(b'data')\n"
                    "headers = {\"Access-Control-Allow-Origin\": \"*\"}\n"
                )
            }
        )
        self.assertTrue(
            {
                "source.debug_enabled",
                "source.tls_verification_disabled",
                "source.weak_cryptographic_hash",
                "source.wildcard_cors",
            }.issubset(rule_ids(result))
        )

    def test_dockerfile_checks_and_pinned_image_control(self) -> None:
        result = scan_files({"Dockerfile": "FROM nginx:latest\nCMD [\"nginx\"]\n"})
        self.assertTrue({"container.latest_tag", "container.root_user"}.issubset(rule_ids(result)))
        pinned = scan_files(
            {
                "Dockerfile": (
                    "FROM nginx@sha256:abcdef\n"
                    "USER app\n"
                    "CMD [\"nginx\"]\n"
                )
            }
        )
        self.assertNotIn("container.latest_tag", rule_ids(pinned))
        self.assertNotIn("container.root_user", rule_ids(pinned))

    def test_kubernetes_checks(self) -> None:
        result = scan_files(
            {
                "deployment.yaml": """apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - image: nginx:latest
          securityContext:
            privileged: true
            runAsNonRoot: false
      volumes:
        - name: docker
          hostPath:
            path: /var/run/docker.sock
"""
            }
        )
        self.assertTrue(
            {
                "kubernetes.privileged_container",
                "kubernetes.latest_tag",
                "kubernetes.root_allowed",
                "kubernetes.docker_socket",
            }.issubset(rule_ids(result))
        )
        self.assertNotIn("kubernetes.host_path", rule_ids(result))

    def test_terraform_checks(self) -> None:
        result = scan_files(
            {
                "main.tf": """resource "aws_security_group" "example" {
  ingress {
    from_port = 22
    to_port = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port = 5432
    to_port = 5432
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket" "example" {
  acl = "public-read"
}
"""
            }
        )
        self.assertTrue(
            {
                "iac.unrestricted_ssh",
                "iac.unrestricted_database",
                "iac.public_s3_acl",
            }.issubset(rule_ids(result))
        )

    def test_dependency_advisories_and_unpinned_ranges(self) -> None:
        result = scan_files(
            {
                "requirements.txt": "requests==2.31.0\nflask>=3.0\n",
                "package.json": '{"dependencies":{"lodash":"4.17.20","react":"^18.2.0"}}',
            }
        )
        self.assertIn("dependency.vulnerable", rule_ids(result))
        self.assertIn("dependency.unpinned", rule_ids(result))
        titles = {finding.title for finding in result.findings if finding.rule_id == "dependency.vulnerable"}
        self.assertTrue(any("CVE-2024-35195" in (title or "") for title in titles))
        self.assertTrue(any("CVE-2021-23337" in (title or "") for title in titles))

    def test_lockfile_suppresses_unpinned_range_but_not_advisory(self) -> None:
        result = scan_files(
            {
                "requirements.txt": "requests==2.31.0\nflask>=3.0\n",
                "poetry.lock": "",
            }
        )
        self.assertNotIn("dependency.unpinned", rule_ids(result))
        self.assertIn("dependency.vulnerable", rule_ids(result))

    def test_maven_advisory(self) -> None:
        result = scan_files(
            {
                "pom.xml": """<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
</project>
"""
            }
        )
        self.assertIn("dependency.vulnerable", rule_ids(result))

    def test_scanner_skips_excluded_and_binary_files(self) -> None:
        result = scan_files(
            {
                ".git/config": "DEBUG = True\n",
                "src/app.py": "DEBUG = True\n",
                "src/image.bin": b"\x00\x01\x02",
            }
        )
        self.assertEqual(result.metadata.files_scanned, 1)
        self.assertEqual(result.metadata.skipped_files, 1)
        self.assertEqual(rule_ids(result), {"source.debug_enabled"})

    def test_max_file_size_is_enforced(self) -> None:
        result = scan_files({"large.txt": "A" * 100}, config={"max_file_size": 10})
        self.assertEqual(result.metadata.files_scanned, 0)
        self.assertEqual(result.metadata.skipped_files, 1)


if __name__ == "__main__":
    unittest.main()
