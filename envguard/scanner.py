import re
from dataclasses import dataclass, field
from pathlib import Path
from datetime import datetime


@dataclass
class Finding:
    severity: str       # "critical", "high", "medium", "low", "info"
    rule: str           # rule identifier
    file: str           # relative file path
    line: int           # line number (0 for file-wide)
    message: str
    key: str = ""       # affected key, if applicable
    value: str = ""     # affected value (redacted), if applicable


@dataclass
class ScanResult:
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    gitignore_present: bool = False
    gitignore_covers_env: bool = False

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "critical")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")

    @property
    def ok(self) -> bool:
        return self.critical_count == 0 and self.high_count == 0


# ── Pattern detectors ──────────────────────────────────────────────────

_API_KEY_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?key|auth[_-]?token)\s*=\s*(?![$\{%])"), "high"),
    (re.compile(r"(?i)(private[_-]?key|client[_-]?secret)\s*=\s*(?![$\{%])"), "critical"),
    (re.compile(r"(?i)(password|passwd|pwd)\s*=\s*(?![$\{%])"), "high"),
    (re.compile(r"(?i)(token|jwt[_-]?secret|signing[_-]?key)\s*=\s*(?![$\{%])"), "high"),
    (re.compile(r"(?i)(database[_-]?url|db[_-]?url|mongo[_-]?uri|redis[_-]?url)\s*=\s*(?![$\{%])"), "critical"),
    (re.compile(r"(?i)(connection[_-]?string|conn[_-]?str)\s*=\s*(?![$\{%])"), "high"),
]

_STANDALONE_PATTERNS = [
    (re.compile(r'([A-Za-z_]\w{2,30})\s*=\s*["\']?[a-zA-Z0-9+/=]{30,}["\']?\s*$'), "high"),
    (re.compile(r'([A-Za-z_]\w{2,30})\s*=\s*[\w]{40,}\s*$'), "medium"),
    (re.compile(r'([A-Za-z_]\w{2,30})\s*=\s*(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}'), "low"),
]

_EXAMPLE_DEFAULT_SENSITIVE = [
    (re.compile(r"(?i)(password|passwd|pwd|secret|token|key)\s*=\s*[A-Za-z0-9_\-!@#$%^&*()+]"), "medium"),
    (re.compile(r"(?i)(host|port|debug|environment)\s*=\s*prod"), "low"),
]


def _redact(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def _parse_env_line(line: str) -> tuple[str, str] | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    # Handle export VAR=val
    if line.startswith("export "):
        line = line[7:].strip()
    if "=" not in line:
        return None
    key, _, value = line.partition("=")
    key = key.strip()
    value = value.strip().strip('"').strip("'")
    return key, value


# ── Scanners ───────────────────────────────────────────────────────────

def _scan_env_file(filepath: Path, is_example: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    rel = str(filepath)
    content = filepath.read_text(errors="replace")
    lines = content.split("\n")

    patterns = _API_KEY_PATTERNS + _STANDALONE_PATTERNS
    if is_example:
        patterns += _EXAMPLE_DEFAULT_SENSITIVE

    for i, line in enumerate(lines, 1):
        parsed = _parse_env_line(line)
        if not parsed:
            continue
        key, value = parsed

        for pattern, severity in patterns:
            m = pattern.search(line.strip())
            if m:
                rule = f"hardcoded_{severity}"
                if value and not value.startswith("$") and not value.startswith("${"):
                    redacted = _redact(value)
                    findings.append(Finding(
                        severity=severity, rule=rule, file=rel, line=i,
                        message=f"Sensitive value detected: {key}={redacted}",
                        key=key, value=redacted,
                    ))
                    break  # one finding per line

    return findings


def _check_gitignore(project_root: Path) -> tuple[bool, bool]:
    gi_path = project_root / ".gitignore"
    present = gi_path.exists()
    covers = False
    if present:
        content = gi_path.read_text(errors="replace")
        covers = bool(re.search(r"(?m)^\.env[\s#]|^\.env\*|^\.env\.", content))
    return present, covers


def _find_env_files(project_root: Path) -> list[Path]:
    env_files: list[Path] = []
    for pattern in ["**/.env", "**/.env.*", "**/.env.example", "**/.env.local",
                    "**/.env.development", "**/.env.production", "**/.env.staging"]:
        for f in project_root.glob(pattern):
            if f.is_file() and ".git/" not in str(f) and "node_modules" not in str(f):
                if f not in env_files:
                    env_files.append(f)
    return sorted(env_files)


def _check_git_tracked(project_root: Path, env_files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    import subprocess
    for f in env_files:
        try:
            result = subprocess.run(
                ["git", "ls-files", "--error-unmatch", str(f.relative_to(project_root))],
                cwd=str(project_root), capture_output=True, text=True,
            )
            if result.returncode == 0:
                findings.append(Finding(
                    severity="critical", rule="git_tracked",
                    file=str(f.relative_to(project_root)), line=0,
                    message=".env file is tracked by Git — contains sensitive data in version control history",
                ))
        except Exception:
            pass
    return findings


def scan(project_root: str | Path) -> ScanResult:
    root = Path(project_root).resolve()
    result = ScanResult()

    env_files = _find_env_files(root)
    result.files_scanned = len(env_files)

    result.gitignore_present, result.gitignore_covers_env = _check_gitignore(root)

    if not result.gitignore_present:
        result.findings.append(Finding(
            severity="high", rule="no_gitignore",
            file="<project root>", line=0,
            message="No .gitignore file found — .env files may be accidentally committed",
        ))
    elif not result.gitignore_covers_env:
        result.findings.append(Finding(
            severity="high", rule="gitignore_missing_env",
            file=".gitignore", line=0,
            message=".gitignore exists but does not exclude .env files",
        ))

    for env_file in env_files:
        is_example = "example" in env_file.name or "sample" in env_file.name
        result.findings.extend(_scan_env_file(env_file, is_example=is_example))

    if root.joinpath(".git").is_dir():
        result.findings.extend(_check_git_tracked(root, env_files))

    result.findings.sort(key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[f.severity])

    return result


# ── Fix actions ────────────────────────────────────────────────────────

def fix_gitignore(project_root: str | Path) -> bool:
    root = Path(project_root).resolve()
    gi_path = root / ".gitignore"
    entry = ".env*\n"

    if gi_path.exists():
        content = gi_path.read_text(errors="replace")
        if ".env" in content:
            return False
        gi_path.write_text(content.rstrip("\n") + "\n" + entry)
    else:
        gi_path.write_text(entry)
    return True


def git_untrack_env_files(project_root: str | Path) -> list[str]:
    root = Path(project_root).resolve()
    env_files = _find_env_files(root)
    removed: list[str] = []
    import subprocess
    for f in env_files:
        try:
            rel = str(f.relative_to(root))
            subprocess.run(
                ["git", "rm", "--cached", rel],
                cwd=str(root), capture_output=True, text=True,
            )
            removed.append(rel)
        except Exception:
            pass
    return removed