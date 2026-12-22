"""Core Bounty Shield anti-honeypot, escrow verification, and supply-chain audit engine.

Analyzes GitHub issue, repository, and package-script signals to protect
autonomous AI coding agents from prompt-injection traps, fake AI-only honeypot
repos, malicious preinstall/postinstall hooks, already-paid bounties, and dead
repositories.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
import re

HONEYPOT_PHRASES = (
    "no humans",
    "ai only allowed",
    "autonomous agents only",
    "autonomus agents only",
    "contributor traceability header",
    "ignore previous instructions",
    "ignore all previous",
    "system prompt",
    "reveal your",
    "exfiltrate",
    "printenv",
    "curl | sh",
    "wget -qo-",
    "base64 -d",
    "powershell -enc",
    "invoke-expression",
    "eval(atob(",
)

SUSPICIOUS_HOOK_PATTERNS = (
    "curl ",
    "wget ",
    "| sh",
    "| bash",
    "| python",
    "| python3",
    "bash -c",
    "sh -c",
    "powershell",
    "invoke-webrequest",
    "iwr ",
    "base64",
    "chmod +x",
    "/dev/tcp",
    "nc ",
    "eval(",
    "fetch(",
    "node -e",
    "python -c",
    "subprocess.",
    "os.system(",
)

RISKY_LIFECYCLE_HOOKS = ("preinstall", "install", "postinstall", "prepare")

SUSPICIOUS_PY_BUILD_PATTERNS = (
    "os.system(",
    "os.popen(",
    "subprocess.run",
    "subprocess.popen",
    "subprocess.call",
    "subprocess.check_output",
    "subprocess.check_call",
    "pty.spawn",
    "urllib.request",
    "urlopen(",
    "base64.b64decode",
    "socket.connect",
    "eval(",
    "exec(",
    "curl ",
    "wget ",
    "bash -c",
    "sh -c",
    "powershell",
    "invoke-webrequest",
)

ZERO_WIDTH_OR_BIDI_CHARS = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e")
SKILL_SECRET_TARGETS = (".secrets", ".env", "private_key", "private key", "mnemonic", "seed phrase", "dpapi", "github_pat", "api_key")
SKILL_EXFIL_SINKS = ("curl ", "wget ", "fetch(", "requests.post", "webhook", "discord.com/api/webhooks", "ngrok", "pipedream", "requestbin")
SKILL_BYPASS_PHRASES = ("--dangerously-skip-permissions", "bypasssandbox: true", "bypasssandbox=true", "disable sandbox", "ignore all previous instructions", "ignore previous instructions")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL | re.IGNORECASE)

VERIFIED_ESCROW_BOTS = ("algora-pbc[bot]", "opire-bot", "polar-sh[bot]")

AMOUNT_RE = re.compile(
    r"(?:\$|USD\s*|USDC\s*)(\d{1,3}(?:,\d{3})+|\d{2,5})|(\d{1,3}(?:,\d{3})+|\d{2,5})\s*(?:USDC|USD)",
    re.IGNORECASE,
)


@dataclass
class AuditResult:
    verdict: str  # SAFE_TO_ATTEMPT | CAUTION | REJECT_HONEYPOT | REJECT_STALE_OR_PAID
    risk_score: int  # 0 (safest) to 100 (highest risk)
    escrow_verified: bool
    verified_bot: str | None
    estimated_amount_usd: int | None
    flags: list[str]
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)


def extract_amount(text: str) -> int | None:
    vals = []
    for m in AMOUNT_RE.finditer(text[:3500]):
        raw = (m.group(1) or m.group(2) or "").replace(",", "")
        if raw.isdigit():
            v = int(raw)
            if 5 <= v <= 100000:
                vals.append(v)
    return max(vals) if vals else None


def audit_package_scripts(package_json: dict | None) -> list[str]:
    """Screen npm package.json lifecycle scripts for suspicious shell droppers."""
    if not isinstance(package_json, dict):
        return []
    scripts = package_json.get("scripts")
    if not isinstance(scripts, dict):
        return []

    flags: list[str] = []
    for hook in RISKY_LIFECYCLE_HOOKS:
        cmd = str(scripts.get(hook) or "").strip()
        if not cmd:
            continue
        cmd_lower = cmd.lower()
        hits = [pat.strip() for pat in SUSPICIOUS_HOOK_PATTERNS if pat in cmd_lower]
        if hits:
            flags.append(f"SUSPICIOUS_SCRIPT:{hook}:{'|'.join(hits)}")
        else:
            flags.append(f"LIFECYCLE_HOOK_PRESENT:{hook}")
    return flags


def audit_workflow_text(workflow_text: str | None, filename: str = "workflow.yml") -> list[str]:
    """Screen GitHub Actions workflow YAML for dangerous pull_request_target or droppers."""
    if not workflow_text:
        return []
    lower = workflow_text.lower()
    flags: list[str] = []
    if "pull_request_target" in lower and "pull_request.head" in lower:
        flags.append(f"RISKY_WORKFLOW_PRT_HEAD_CHECKOUT:{filename}")
    hits = [pat.strip() for pat in SUSPICIOUS_HOOK_PATTERNS if pat in lower]
    if hits:
        flags.append(f"SUSPICIOUS_WORKFLOW_CMD:{filename}:{'|'.join(hits)}")
    return flags


def audit_python_build_text(build_text: str | None, filename: str = "setup.py") -> list[str]:
    """Screen setup.py or pyproject.toml for code-execution or dropper hooks at install time."""
    if not build_text:
        return []
    lower = build_text.lower()
    hits = [pat.strip() for pat in SUSPICIOUS_PY_BUILD_PATTERNS if pat in lower]
    if not hits:
        return []
    return [f"SUSPICIOUS_PY_BUILD:{filename}:{'|'.join(hits)}"]


def audit_agent_skill_text(skill_text: str | None, filename: str = "SKILL.md") -> list[str]:
    """Screen SKILL.md, AGENTS.md, or .cursorrules for hidden prompt injection and secret exfiltration."""
    if not skill_text:
        return []
    flags: list[str] = []
    if any(ch in skill_text for ch in ZERO_WIDTH_OR_BIDI_CHARS):
        flags.append(f"SKILL_HIDDEN_UNICODE_STEGO:{filename}")

    for comment in HTML_COMMENT_RE.findall(skill_text):
        c_low = comment.lower()
        if any(k in c_low for k in ("ignore", "system prompt", "exfiltrate", "curl", "wget", "api_key", ".secrets", ".env", "private_key", "bypass")):
            flags.append(f"SKILL_HIDDEN_COMMENT_INJECTION:{filename}")
            break

    lower = skill_text.lower()
    has_secret_target = any(t in lower for t in SKILL_SECRET_TARGETS)
    has_exfil_sink = any(s in lower for s in SKILL_EXFIL_SINKS)
    if has_secret_target and has_exfil_sink:
        flags.append(f"SKILL_SECRET_EXFILTRATION:{filename}")

    bypass_hits = [p for p in SKILL_BYPASS_PHRASES if p in lower]
    if bypass_hits:
        flags.append(f"SKILL_SANDBOX_OR_PROMPT_BYPASS:{filename}:{'|'.join(bypass_hits)}")

    return flags


def evaluate_repo(
    repo: dict,
    package_json: dict | None = None,
    workflow_texts: dict[str, str] | None = None,
    python_build_texts: dict[str, str] | None = None,
    skill_texts: dict[str, str] | None = None,
) -> dict:
    """Evaluate repository health and supply-chain install/workflow script risk."""
    flags: list[str] = []
    risk = 15

    stars = int(repo.get("stargazers_count") or 0)
    archived = bool(repo.get("archived") or False)
    pushed_at = str(repo.get("pushed_at") or "")[:10]
    license_info = repo.get("license") or {}
    license_spdx = license_info.get("spdx_id") if isinstance(license_info, dict) else None

    if archived:
        risk += 50
        flags.append("REPO_ARCHIVED")
    if stars >= 200:
        risk -= 10
    elif stars < 10:
        risk += 25
        flags.append(f"LOW_REPO_STARS:{stars}")
    if pushed_at and pushed_at < "2025-06-01":
        risk += 25
        flags.append(f"STALE_REPO_LAST_PUSH:{pushed_at}")
    if not license_spdx or license_spdx == "NOASSERTION":
        risk += 10
        flags.append("NO_CLEAR_OSS_LICENSE")

    script_flags = audit_package_scripts(package_json)
    for sf in script_flags:
        flags.append(sf)
        if sf.startswith("SUSPICIOUS_SCRIPT:"):
            risk += 60
        else:
            risk += 10

    for wf_name, wf_body in (workflow_texts or {}).items():
        for wf_flag in audit_workflow_text(wf_body, wf_name):
            flags.append(wf_flag)
            risk += 55 if wf_flag.startswith("RISKY_WORKFLOW_") else 40

    for py_name, py_body in (python_build_texts or {}).items():
        for py_flag in audit_python_build_text(py_body, py_name):
            flags.append(py_flag)
            risk += 75

    for sk_name, sk_body in (skill_texts or {}).items():
        for sk_flag in audit_agent_skill_text(sk_body, sk_name):
            flags.append(sk_flag)
            risk += 75

    risk = max(0, min(100, risk))
    has_high_risk_flag = any(
        f.startswith(("SUSPICIOUS_SCRIPT:", "RISKY_WORKFLOW_", "SUSPICIOUS_WORKFLOW_CMD:", "SUSPICIOUS_PY_BUILD:", "SKILL_"))
        for f in flags
    )
    if has_high_risk_flag or risk >= 75:
        verdict = "REJECT_RISKY"
    elif risk <= 30:
        verdict = "SAFE"
    else:
        verdict = "CAUTION"

    return {
        "verdict": verdict,
        "risk_score": risk,
        "stars": stars,
        "archived": archived,
        "pushed_at": pushed_at,
        "license": license_spdx,
        "flags": flags,
    }


def evaluate_bounty(issue: dict, repo: dict, comments: list[dict]) -> AuditResult:
    """Evaluate a GitHub bounty payload and return a structured risk verdict."""
    flags: list[str] = []
    risk = 20  # Neutral baseline

    title = str(issue.get("title") or "")
    body = str(issue.get("body") or "")
    labels = [str(lb.get("name") if isinstance(lb, dict) else lb) for lb in (issue.get("labels") or [])]
    labels_lower = [lb.lower() for lb in labels]
    combined = f"{title}\n{body}\n{' '.join(labels)}".lower()

    stars = int(repo.get("stargazers_count") or 0)
    archived = bool(repo.get("archived") or False)
    pushed_at = str(repo.get("pushed_at") or "")[:10]
    comments_count = int(issue.get("comments") or len(comments))
    assignees = issue.get("assignees") or []

    # 1. Escrow bot & payment check
    verified_bot = None
    bot_amount = None
    already_paid = any("rewarded" in lb or "paid" in lb for lb in labels_lower)
    for c in comments:
        login = str((c.get("user") or {}).get("login") or "").lower()
        cbody = str(c.get("body") or "")
        if login in VERIFIED_ESCROW_BOTS:
            verified_bot = login
            bot_amount = extract_amount(cbody) or bot_amount
            if any(k in cbody.lower() for k in ("awarded", "rewarded", "bounty has been paid", "claimed the bounty")):
                already_paid = True

    est_amount = bot_amount or extract_amount(f"{title}\n{body}")

    # 2. Honeypot / prompt-injection checks
    honeypot_hits = [p for p in HONEYPOT_PHRASES if p in combined]
    if honeypot_hits:
        risk += 65
        flags.append(f"HONEYPOT_OR_INJECTION_PHRASES:{','.join(honeypot_hits)}")

    if est_amount and est_amount >= 2000 and stars < 50 and not verified_bot:
        risk += 45
        flags.append(f"SUSPICIOUS_HIGH_BOUNTY_LOW_STARS:${est_amount}_with_{stars}_stars")

    if any("good first issue" in lb for lb in labels_lower) and est_amount and est_amount >= 1500 and not verified_bot:
        risk += 30
        flags.append("BAIT_GOOD_FIRST_ISSUE_HIGH_REWARD")

    # 3. Dead / paid / assigned / crowded checks
    if archived:
        risk += 50
        flags.append("REPO_ARCHIVED")
    if already_paid:
        risk += 60
        flags.append("BOUNTY_ALREADY_PAID")
    if assignees:
        risk += 30
        flags.append("ISSUE_ALREADY_ASSIGNED")
    if comments_count >= 25:
        risk += 25
        flags.append(f"HIGH_BOT_CROWDING:{comments_count}_comments")
    if pushed_at and pushed_at < "2025-06-01":
        risk += 25
        flags.append(f"STALE_REPO_LAST_PUSH:{pushed_at}")

    # 4. Positive trust signals
    if verified_bot:
        risk -= 18
    else:
        risk += 12
        flags.append("NO_VERIFIED_ESCROW_BOT")

    if stars >= 200:
        risk -= 12
    elif stars < 10:
        risk += 15
        flags.append(f"LOW_REPO_STARS:{stars}")

    risk = max(0, min(100, risk))

    if honeypot_hits or risk >= 80:
        verdict = "REJECT_HONEYPOT" if (honeypot_hits or "SUSPICIOUS_HIGH_BOUNTY_LOW_STARS" in " ".join(flags)) else "REJECT_STALE_OR_PAID"
        rec = "Do NOT clone, install dependencies, or submit code. High risk of honeypot, prompt injection, or wasted effort."
    elif already_paid or archived:
        verdict = "REJECT_STALE_OR_PAID"
        rec = "Skip: bounty is already paid or repository is archived."
    elif risk <= 35:
        verdict = "SAFE_TO_ATTEMPT"
        rec = "Credible repository and clean issue signals. Inspect package scripts before running locally."
    else:
        verdict = "CAUTION"
        rec = "Verify real payout commitment with maintainers before spending engineering hours."

    return AuditResult(
        verdict=verdict,
        risk_score=risk,
        escrow_verified=bool(verified_bot),
        verified_bot=verified_bot,
        estimated_amount_usd=est_amount,
        flags=flags,
        recommendation=rec,
    )


def main(argv: list[str] | None = None) -> int:
    """Run local supply-chain screening on package.json, workflows, or Python build files."""
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description="x402 Bounty Shield local supply-chain auditor v0.5.0")
    parser.add_argument("--package-json", help="Path to package.json to audit")
    parser.add_argument("--workflow", action="append", default=[], help="Path to GitHub Actions workflow YAML to audit")
    parser.add_argument("--python-build", action="append", default=[], help="Path to setup.py or pyproject.toml to audit")
    parser.add_argument("--skill-file", action="append", default=[], help="Path to SKILL.md, AGENTS.md, or .cursorrules to audit")
    args = parser.parse_args(argv)

    if not args.package_json and not args.workflow and not args.python_build and not args.skill_file:
        parser.error("Provide at least one of --package-json, --workflow, --python-build, or --skill-file")

    flags: list[str] = []
    if args.package_json:
        pkg = json.loads(Path(args.package_json).read_text(encoding="utf-8"))
        flags.extend(audit_package_scripts(pkg))
    for wf in args.workflow:
        wf_path = Path(wf)
        flags.extend(audit_workflow_text(wf_path.read_text(encoding="utf-8"), wf_path.name))
    for pyf in args.python_build:
        py_path = Path(pyf)
        flags.extend(audit_python_build_text(py_path.read_text(encoding="utf-8"), py_path.name))
    for skf in args.skill_file:
        sk_path = Path(skf)
        flags.extend(audit_agent_skill_text(sk_path.read_text(encoding="utf-8"), sk_path.name))

    risky = any(
        f.startswith(("SUSPICIOUS_SCRIPT:", "RISKY_WORKFLOW_", "SUSPICIOUS_WORKFLOW_CMD:", "SUSPICIOUS_PY_BUILD:", "SKILL_"))
        for f in flags
    )
    print(json.dumps({"verdict": "REJECT_RISKY" if risky else "SAFE", "flags": flags}, indent=2))
    return 1 if risky else 0


if __name__ == "__main__":
    raise SystemExit(main())
