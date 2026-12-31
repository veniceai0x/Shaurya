from __future__ import annotations

from pathlib import PurePosixPath

from ..models import Finding, SourceFile
from .common import make_finding


def image_is_mutable(image: str) -> bool:
    image = image.strip().strip("\"'")
    if not image or image == "scratch" or "@sha256:" in image:
        return False
    final_component = image.rsplit("/", 1)[-1]
    if ":" not in final_component:
        return True
    return final_component.rsplit(":", 1)[-1] == "latest"


def _dockerfile_image(line: str) -> str | None:
    tokens = line.strip().split()
    if not tokens or tokens[0].upper() != "FROM":
        return None
    for token in tokens[1:]:
        if token.startswith("--"):
            continue
        if token.upper() == "AS":
            break
        return token
    return None


def _is_root_user(value: str) -> bool:
    user = value.strip().split(":", 1)[0]
    return user in {"root", "0"}


def check_dockerfile(source: SourceFile) -> list[Finding]:
    findings: list[Finding] = []
    stages: list[dict[str, int | str | None]] = []
    current: dict[str, int | str | None] | None = None
    for line_number, line in enumerate(source.lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        instruction = stripped.split(None, 1)[0].upper()
        if instruction == "FROM":
            if current is not None:
                stages.append(current)
            image = _dockerfile_image(stripped)
            current = {"from_line": line_number, "image": image, "user": None, "user_line": None}
            if image and image_is_mutable(image):
                findings.append(make_finding("container.latest_tag", source, line_number))
        elif current is not None and instruction == "USER":
            value = stripped.split(None, 1)[1] if len(stripped.split(None, 1)) > 1 else ""
            current["user"] = value
            current["user_line"] = line_number
        if "docker.sock" in line:
            findings.append(make_finding("container.docker_socket", source, line_number))
    if current is not None:
        stages.append(current)
    for stage in stages:
        user = stage.get("user")
        if user is None or _is_root_user(str(user)):
            line_number = int(stage["user_line"] or stage["from_line"] or 1)
            findings.append(make_finding("container.root_user", source, line_number))
    return findings


def check_container(source: SourceFile) -> list[Finding]:
    name = PurePosixPath(source.relative_path).name
    if name == "Dockerfile" or name.endswith(".dockerfile"):
        return check_dockerfile(source)
    compose_name = name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
    if (compose_name or name.endswith(".sh")) and "docker.sock" in source.text:
        return [
            make_finding("container.docker_socket", source, line_number)
            for line_number, line in enumerate(source.lines, start=1)
            if "docker.sock" in line
        ]
    return []
