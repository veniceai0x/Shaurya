from ..models import Finding, SourceFile
from .containers import check_container
from .dependencies import check_dependencies
from .kubernetes import check_kubernetes
from .secrets import check_secrets
from .source import check_source
from .terraform import check_terraform


def run_checks(source: SourceFile, lockfile_present: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(check_secrets(source))
    findings.extend(check_source(source))
    findings.extend(check_container(source))
    findings.extend(check_kubernetes(source))
    findings.extend(check_terraform(source))
    findings.extend(check_dependencies(source, lockfile_present))
    return findings
