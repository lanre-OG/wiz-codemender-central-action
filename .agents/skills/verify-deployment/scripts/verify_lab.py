#!/usr/bin/env python3
"""
[Lab 2] AI-driven Software Vulnerability Management with Wiz & CodeMender —
Student Progress & Deployment Verification Script

Cryptographically binds the student's GCP identity, project ID, timestamp, and exact check
results (SHA-256 of canonical evidence JSON) by minting a Google-signed RS256 OIDC ID token
via the IAM Credentials API (generateIdToken), and outputs `assessment_report_<goal_id>.md`.
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request
import uuid


# ============================================================================
# LAB ASSOCIATION & METADATA (MANDATORY LAB MAPPING)
# ============================================================================
LAB_METADATA: Dict[str, Any] = {
    "lab_id": "lab_2",
    "lab_number": 2,
    "cli_lab_id": "lab-02-wiz-codemender-vulnerability-management",
    "title": "AI-driven Software Vulnerability Management with Wiz & CodeMender",
    "short_title": "Lab 2: AI-driven Software Vulnerability Management with Wiz & CodeMender",
    "max_points": 100,
    "passing_score": 85,
    "passing_percentage": 85,
}


GOAL_REGISTRY: Dict[str, Dict[str, Any]] = {
    "goal-1-environment-setup": {
        "goal_id": "goal-1-environment-setup",
        "goal_number": 1,
        "title": "Goal 1: Google Cloud Infrastructure Setup",
        "description": (
            "Verify that all collapsed-mode (./setup.sh --collapsed) Google Cloud infrastructure "
            "components are configured (APIs, IAM, Secret Manager schema, Artifact Registry, GCS bucket, "
            "Cloud Run Job, and GitHub Actions WIF — pure GCP checks, zero live Wiz calls)."
        ),
        "max_points": 20,
        "implemented": True,
        "steps": [
            {
                "step_id": "step-1",
                "step_number": 1,
                "title": "Step 1: Core GCP APIs, Service Accounts & Least-Privilege IAM",
                "pillar": "Pillar 1: Core GCP APIs, Service Accounts & Least-Privilege IAM",
                "max_points": 5,
            },
            {
                "step_id": "step-2",
                "step_number": 2,
                "title": "Step 2: Secret Manager (wiz-mcp-config) Provisioned",
                "pillar": "Pillar 2: Secret Manager (wiz-mcp-config) Provisioned",
                "max_points": 5,
            },
            {
                "step_id": "step-3",
                "step_number": 3,
                "title": "Step 3: Artifact Registry, Scan Artifacts Bucket & Cloud Run Worker Job",
                "pillar": "Pillar 3: Artifact Registry, Scan Artifacts Bucket & Cloud Run Worker Job",
                "max_points": 5,
            },
            {
                "step_id": "step-4",
                "step_number": 4,
                "title": "Step 4: GitHub Actions Workload Identity Federation (WIF)",
                "pillar": "Pillar 4: GitHub Actions Workload Identity Federation (WIF)",
                "max_points": 5,
            },
        ],
    },
    "goal-2-wiz-resources": {
        "goal_id": "goal-2-wiz-resources",
        "goal_number": 2,
        "title": "Goal 2: Wiz Configuration, MCP & Posture Issues",
        "description": (
            "Extract Wiz credentials from Secret Manager (wiz-mcp-config) and verify the student's "
            "LDAP-prefixed MCP server deployment, live Wiz MCP target GitHub repo retrieval, custom "
            "Posture Policy, Automation Workflow, and Posture Issue in Wiz."
        ),
        "max_points": 40,
        "implemented": True,
        "steps": [
            {
                "step_id": "step-1",
                "step_number": 1,
                "title": "Step 1: Wiz MCP Integration Deployment & Live GitHub Repo Context",
                "pillar": "Pillar 1: Wiz MCP Integration Deployment & Live GitHub Repo Context",
                "max_points": 10,
            },
            {
                "step_id": "step-2",
                "step_number": 2,
                "title": "Step 2: Wiz Custom Posture Policy",
                "pillar": "Pillar 2: Wiz Custom Posture Policy",
                "max_points": 10,
            },
            {
                "step_id": "step-3",
                "step_number": 3,
                "title": "Step 3: Wiz Automation Workflow",
                "pillar": "Pillar 3: Wiz Automation Workflow",
                "max_points": 10,
            },
            {
                "step_id": "step-4",
                "step_number": 4,
                "title": "Step 4: Posture Issue for Student's Posture Policy",
                "pillar": "Pillar 4: Posture Issue for Student's Posture Policy",
                "max_points": 10,
            },
        ],
    },
    "goal-3-target-repo-remediation": {
        "goal_id": "goal-3-target-repo-remediation",
        "goal_number": 3,
        "title": "Goal 3: Target Repository Remediation Workflow, Issue & Pull Request",
        "description": (
            "Automatically resolve the student's target GitHub repository from Goal 2 Wiz Posture Issues "
            "(and WIF bindings) and verify the CodeMender Security Suite (Slim) workflow in codemender.yml, "
            "a successful action run beginning with the student's Wiz Posture Policy name, a corresponding "
            "GitHub Issue, and a Pull Request created from that Issue."
        ),
        "max_points": 40,
        "implemented": True,
        "steps": [
            {
                "step_id": "step-1",
                "step_number": 1,
                "title": "Step 1: CodeMender Workflow Definition (codemender.yml)",
                "pillar": "Pillar 1: CodeMender Workflow Definition (codemender.yml)",
                "max_points": 10,
            },
            {
                "step_id": "step-2",
                "step_number": 2,
                "title": "Step 2: Successful Action Run for Wiz Posture Policy",
                "pillar": "Pillar 2: Successful Action Run for Wiz Posture Policy",
                "max_points": 10,
            },
            {
                "step_id": "step-3",
                "step_number": 3,
                "title": "Step 3: GitHub Issue Created for Wiz Posture Policy",
                "pillar": "Pillar 3: GitHub Issue Created for Wiz Posture Policy",
                "max_points": 10,
            },
            {
                "step_id": "step-4",
                "step_number": 4,
                "title": "Step 4: Pull Request Created from Remediation Issue",
                "pillar": "Pillar 4: Pull Request Created from Remediation Issue",
                "max_points": 10,
            },
        ],
    },
}

# Alias map for `--goal` short names
GOAL_ALIASES: Dict[str, str] = {
    "1": "goal-1-environment-setup",
    "goal-1": "goal-1-environment-setup",
    "goal-1-environment-setup": "goal-1-environment-setup",
    "goal-1-setup": "goal-1-environment-setup",
    "setup": "goal-1-environment-setup",
    "2": "goal-2-wiz-resources",
    "goal-2": "goal-2-wiz-resources",
    "goal-2-wiz-resources": "goal-2-wiz-resources",
    "goal-2-wiz": "goal-2-wiz-resources",
    "wiz": "goal-2-wiz-resources",
    "wiz-resources": "goal-2-wiz-resources",
    "3": "goal-3-target-repo-remediation",
    "goal-3": "goal-3-target-repo-remediation",
    "goal-3-target-repo-remediation": "goal-3-target-repo-remediation",
    "goal-3-remediation": "goal-3-target-repo-remediation",
    "remediation": "goal-3-target-repo-remediation",
    "github": "goal-3-target-repo-remediation",
    "pr": "goal-3-target-repo-remediation",
}

EXPECTED_COLLAPSED_APIS: List[str] = [
    "artifactregistry.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "aiplatform.googleapis.com",
    "logging.googleapis.com",
    "iam.googleapis.com",
    "storage.googleapis.com",
]

EXPECTED_RUNNER_ROLES: List[str] = [
    "roles/secretmanager.secretAccessor",
    "roles/aiplatform.user",
    "roles/logging.logWriter",
    "roles/logging.viewer",
    "roles/run.developer",
]


def _build_ssl_context() -> ssl.SSLContext:
    """Builds a verified TLS context compatible with macOS Python and Linux."""
    cafile = os.environ.get("SSL_CERT_FILE", "")
    if not cafile or not Path(cafile).is_file():
        if Path("/etc/ssl/cert.pem").is_file():
            cafile = "/etc/ssl/cert.pem"
        else:
            try:
                import certifi  # type: ignore
                cafile = certifi.where()
            except Exception:
                cafile = ""
    if cafile:
        return ssl.create_default_context(cafile=cafile)
    return ssl.create_default_context()


_SSL_CTX = _build_ssl_context()


def _run_cmd(args: List[str], cwd: Optional[Path] = None, timeout: int = 30) -> Tuple[int, str, str]:
    """Safely executes an allow-listed CLI binary without shell=True."""
    try:
        proc = subprocess.run(
            args,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except Exception as exc:
        return 1, "", str(exc)


def _http_json(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[Dict[str, Any]] = None,
    timeout: int = 90,
) -> Tuple[int, Any, str]:
    """Performs an HTTPS JSON request using standard library urllib."""
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data_bytes = None
    if body is not None:
        data_bytes = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(url=url, data=data_bytes, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw), raw
            except json.JSONDecodeError:
                return resp.status, None, raw
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace") if err.fp else str(err)
        try:
            return err.code, json.loads(raw), raw
        except json.JSONDecodeError:
            return err.code, None, raw
    except Exception as exc:
        return 0, None, str(exc)


def _decode_jwt_unverified(jwt_token: str) -> Dict[str, Any]:
    """Decodes JWT header and payload without modifying or stripping signature."""
    parts = jwt_token.split(".")
    if len(parts) != 3:
        return {}

    def _b64_decode(segment: str) -> Dict[str, Any]:
        padded = segment + "=" * (-len(segment) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        return json.loads(raw.decode("utf-8"))

    try:
        return {
            "header": _b64_decode(parts[0]),
            "payload": _b64_decode(parts[1]),
        }
    except Exception:
        return {}


def get_access_token() -> Tuple[str, str]:
    """Retrieves an active GCP OAuth2 access token and reports its source."""
    for env_key in ("GCP_ACCESS_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN"):
        env_token = os.environ.get(env_key, "").strip()
        if env_token:
            return env_token, f"env:{env_key}"

    token_file = os.environ.get("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", "").strip()
    if not token_file and Path("/tmp/gcp_12h_token.txt").is_file():
        token_file = "/tmp/gcp_12h_token.txt"

    if token_file and Path(token_file).is_file():
        token_val = Path(token_file).read_text(encoding="utf-8").strip()
        if token_val:
            return token_val, f"file:{token_file}"

    gcloud_bin = shutil.which("gcloud")
    if gcloud_bin:
        rc, out, _ = _run_cmd([gcloud_bin, "auth", "print-access-token"])
        if rc == 0 and out:
            return out.splitlines()[-1].strip(), "gcloud:print-access-token"

    raise RuntimeError(
        "Unable to obtain a GCP access token. Authenticate with `gcloud auth login` "
        "or set `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE`."
    )


def resolve_project_id(explicit_project: Optional[str], repo_root: Path) -> str:
    """Resolves the target GCP project ID from CLI flag, env, terraform state, or gcloud."""
    if explicit_project:
        return explicit_project.strip()

    for env_key in ("GOOGLE_CLOUD_PROJECT", "GCP_PROJECT", "CLOUDSDK_CORE_PROJECT"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val

    for tf_state in (
        repo_root / "infra" / "consumer" / "terraform.tfstate",
        repo_root / "infra" / "host" / "terraform.tfstate",
        repo_root / "terraform" / "terraform.tfstate",
    ):
        if tf_state.is_file():
            try:
                state_data = json.loads(tf_state.read_text(encoding="utf-8"))
                outputs = state_data.get("outputs", {})
                proj_val = outputs.get("project_id", {}).get("value")
                if proj_val:
                    return str(proj_val).strip()
            except Exception:
                pass

    gcloud_bin = shutil.which("gcloud")
    if gcloud_bin:
        rc, out, _ = _run_cmd([gcloud_bin, "config", "get-value", "project"])
        if rc == 0 and out and out != "(unset)":
            return out.splitlines()[-1].strip()

    raise RuntimeError("Could not resolve GCP project ID. Pass `--project-id <PROJECT_ID>`.")


def resolve_student_identity(
    access_token: str,
    project_id: str,
    auth_headers: Dict[str, str],
    explicit_student_id: Optional[str],
) -> Dict[str, Any]:
    """Resolves and verifies the authenticated GCP identity via Google OAuth2 tokeninfo & IAM."""
    url = f"https://oauth2.googleapis.com/tokeninfo?access_token={urllib.parse.quote(access_token)}"
    status, data, _ = _http_json(url)
    token_email = ""
    token_sub = ""
    token_azp = ""
    expires_in = 0
    if status == 200 and isinstance(data, dict):
        token_email = str(data.get("email", ""))
        token_sub = str(data.get("sub", ""))
        token_azp = str(data.get("azp", ""))
        try:
            expires_in = int(data.get("expires_in", 0))
        except (TypeError, ValueError):
            expires_in = 0

    if not token_email and token_azp:
        sa_url = f"https://iam.googleapis.com/v1/projects/{project_id}/serviceAccounts/{urllib.parse.quote(token_azp)}"
        st_sa, data_sa, _ = _http_json(sa_url, headers=auth_headers)
        if st_sa == 200 and isinstance(data_sa, dict) and data_sa.get("email"):
            token_email = str(data_sa["email"])
            if not token_sub:
                token_sub = str(data_sa.get("uniqueId", token_azp))

    gcloud_account = ""
    gcloud_bin = shutil.which("gcloud")
    if gcloud_bin:
        rc, out, _ = _run_cmd([gcloud_bin, "config", "get-value", "account"])
        if rc == 0 and out and out != "(unset)":
            gcloud_account = out.splitlines()[-1].strip()

    student_id = (
        explicit_student_id
        or os.environ.get("STUDENT_ID", "").strip()
        or gcloud_account
        or token_email
        or f"sub:{token_sub or token_azp}"
    )

    return {
        "student_id": student_id,
        "authenticated_principal_email": token_email or gcloud_account or "unknown",
        "authenticated_principal_sub": token_sub or token_azp or "unknown",
        "authorized_party_azp": token_azp or "unknown",
        "gcloud_config_account": gcloud_account or "unknown",
        "token_expires_in_seconds": expires_in,
    }


def get_project_metadata(project_id: str, auth_headers: Dict[str, str]) -> Dict[str, Any]:
    """Fetches project number and lifecycle state from Cloud Resource Manager API."""
    url = f"https://cloudresourcemanager.googleapis.com/v1/projects/{urllib.parse.quote(project_id)}"
    status, data, _ = _http_json(url, headers=auth_headers)
    if status == 200 and isinstance(data, dict):
        return {
            "project_id": data.get("projectId", project_id),
            "project_number": str(data.get("projectNumber", "")),
            "name": data.get("name", project_id),
            "lifecycle_state": data.get("lifecycleState", "UNKNOWN"),
        }
    return {
        "project_id": project_id,
        "project_number": "unknown",
        "name": project_id,
        "lifecycle_state": "UNKNOWN",
    }


def make_check(
    check_id: str,
    pillar: str,
    title: str,
    passed: bool,
    max_points: int,
    earned_points: int,
    summary: str,
    evidence: Dict[str, Any],
) -> Dict[str, Any]:
    step_num = check_id.split(".")[0] if "." in check_id else "1"
    step_id = f"step-{step_num}"
    step_title = pillar.replace(f"Pillar {step_num}:", f"Step {step_num}:")
    return {
        "check_id": check_id,
        "step_id": step_id,
        "step": step_title,
        "pillar": pillar,
        "title": title,
        "status": "PASS" if passed else "FAIL",
        "passed": bool(passed),
        "max_points": max_points,
        "earned_points": earned_points if passed else max(0, earned_points),
        "summary": summary,
        "evidence": evidence,
    }


def resolve_signer_service_account(project_id: str, auth_headers: Dict[str, str]) -> str:
    """
    Resolves an active service account inside `<project_id>` for minting the Google-signed
    RS256 OIDC JWT.
    """
    candidates = [
        f"codemender-slim-runner@{project_id}.iam.gserviceaccount.com",
        f"codemender-slim-builder@{project_id}.iam.gserviceaccount.com",
        f"terraform-deployer@{project_id}.iam.gserviceaccount.com",
    ]
    for sa_email in candidates:
        url_sa = f"https://iam.googleapis.com/v1/projects/{project_id}/serviceAccounts/{urllib.parse.quote(sa_email)}"
        st_sa, data_sa, _ = _http_json(url_sa, headers=auth_headers)
        if st_sa == 200 and isinstance(data_sa, dict) and not data_sa.get("disabled", False):
            return sa_email

    url_list = f"https://iam.googleapis.com/v1/projects/{project_id}/serviceAccounts"
    st_list, data_list, _ = _http_json(url_list, headers=auth_headers)
    if st_list == 200 and isinstance(data_list, dict):
        accounts = data_list.get("accounts", [])
        for acc in accounts:
            email = str(acc.get("email", ""))
            if email.endswith(f"@{project_id}.iam.gserviceaccount.com") and not acc.get("disabled", False):
                return email
        for acc in accounts:
            email = str(acc.get("email", ""))
            if email and not acc.get("disabled", False):
                return email

    return candidates[0]


def mint_google_signed_attestation_jwt(
    project_id: str,
    auth_headers: Dict[str, str],
    student_id: str,
    principal_email: str,
    goal_id: str,
    submission_id: str,
    earned_points: int,
    max_points: int,
    payload_sha256: str,
    timestamp_unix: int,
    lab_id: str = "lab_2",
) -> Dict[str, Any]:
    """
    Mints an asymmetric RS256 OIDC ID token signed by Google's IAM Credentials service
    for an active service account in `<project_id>` whose `aud` claim cryptographically
    binds the student identity, GCP project, lab_id, goal_id, submission_id, signer SA, score,
    timestamp, and the SHA-256 hash of the canonical assessment JSON payload.
    """
    sa_email = resolve_signer_service_account(project_id, auth_headers)
    lab_param = lab_id if lab_id else LAB_METADATA.get("lab_id", "lab_2")
    audience = (
        f"https://lab-assessor.assessment/v1"
        f"?project={urllib.parse.quote(project_id)}"
        f"&principal={urllib.parse.quote(principal_email)}"
        f"&student={urllib.parse.quote(student_id)}"
        f"&goal={urllib.parse.quote(goal_id)}"
        f"&lab={urllib.parse.quote(lab_param)}"
        f"&signer={urllib.parse.quote(sa_email)}"
        f"&score={earned_points}/{max_points}"
        f"&sha256={payload_sha256}"
        f"&ts={timestamp_unix}"
        f"&nonce={urllib.parse.quote(submission_id)}"
    )
    url = (
        f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
        f"{urllib.parse.quote(sa_email)}:generateIdToken"
    )
    st, data, raw = _http_json(
        url,
        method="POST",
        headers=auth_headers,
        body={"audience": audience, "includeEmail": True},
    )
    if st != 200 or not isinstance(data, dict) or not data.get("token"):
        return {
            "status": "ERROR",
            "http_status": st,
            "error": raw[:400],
            "signer_service_account": sa_email,
            "audience": audience,
            "id_token": "",
        }

    id_token = str(data["token"])
    decoded = _decode_jwt_unverified(id_token)

    st_ti, data_ti, _ = _http_json(
        f"https://oauth2.googleapis.com/tokeninfo?id_token={urllib.parse.quote(id_token)}"
    )
    return {
        "status": "SIGNED_BY_GOOGLE_IAM_OIDC",
        "signer_service_account": sa_email,
        "audience": audience,
        "id_token": id_token,
        "jwt_header": decoded.get("header", {}),
        "jwt_payload": decoded.get("payload", {}),
        "google_tokeninfo_verified": st_ti == 200,
        "google_tokeninfo_claims": data_ti if isinstance(data_ti, dict) else {},
    }


def _normalize_submit_url(raw_url: str) -> str:
    """Normalizes any Web Assessor base or API URL into the canonical POST endpoint."""
    url = (raw_url or "").strip().rstrip("/")
    if not url:
        return ""
    if url.endswith("/api/v1/submissions") or url.endswith("/submissions"):
        return url
    if url.endswith("/api/v1"):
        return f"{url}/submissions"
    return f"{url}/api/v1/submissions"


def _get_base_waa_url(submit_url: str) -> str:
    """Extracts the base Web Assessor application root URL from a submit endpoint."""
    url = (submit_url or "").strip().rstrip("/")
    for suffix in ("/api/v1/submissions", "/submissions", "/api/v1"):
        if url.endswith(suffix):
            url = url[:-len(suffix)].rstrip("/")
    return url


def submit_report_to_assessor(
    submit_url: str,
    enrollment_key: str,
    canonical_payload: Dict[str, Any],
    payload_sha256: str,
    attestation: Dict[str, Any],
    md_content: str,
) -> Dict[str, Any]:
    """
    Submits the cryptographically attested Goal report directly to the Web Assessor endpoint.
    Authenticates at the edge using Dual-Gate Option 1:
      1. `Authorization: Bearer <google_signed_oidc_id_token>` (RS256 token signed by Google IAM)
      2. `X-Assessor-Enrollment-Key: <enrollment_key>` (cohort passcode / allow-list key)
    """
    id_token = str(attestation.get("id_token") or "")
    meta = canonical_payload.get("metadata", {})
    goal_id = str(meta.get("goal_id", "goal-1-environment-setup"))
    lab_id = str(meta.get("lab_id") or LAB_METADATA.get("lab_id", "lab_2"))
    headers: Dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Assessor-Goal-Id": goal_id,
        "X-Assessor-Lab-Id": lab_id,
        "X-Assessor-Submission-Id": str(meta.get("submission_id", "")),
        "X-Assessor-Payload-SHA256": payload_sha256,
    }
    if id_token:
        headers["Authorization"] = f"Bearer {id_token}"
    if enrollment_key:
        headers["X-Assessor-Enrollment-Key"] = enrollment_key

    body = {
        "submission_id": meta.get("submission_id", ""),
        "goal_id": goal_id,
        "goal_number": meta.get("goal_number", 1),
        "goal_title": meta.get("goal_title", ""),
        "lab_id": lab_id,
        "student_id": canonical_payload.get("student_identity", {}).get("student_id", ""),
        "project_id": canonical_payload.get("project", {}).get("project_id", ""),
        "payload_sha256": payload_sha256,
        "attestation_jwt": id_token,
        "canonical_payload": canonical_payload,
        "report_markdown": md_content,
    }
    target_url = _normalize_submit_url(submit_url)
    st, data, raw = _http_json(target_url, method="POST", headers=headers, body=body, timeout=60)
    return {
        "http_status": st,
        "accepted": st in (200, 201, 202),
        "response": data if isinstance(data, dict) else {"raw": raw[:400]},
    }


def render_markdown_report(
    canonical_payload: Dict[str, Any],
    canonical_json_str: str,
    payload_sha256: str,
    attestation: Dict[str, Any],
) -> str:
    meta = canonical_payload["metadata"]
    student = canonical_payload["student_identity"]
    project = canonical_payload["project"]
    summary = canonical_payload["summary"]
    checks = canonical_payload["checks"]

    lines: List[str] = []
    lines.append(
        f"# [Lab {meta.get('lab_number', 2)}] {meta.get('lab_title', LAB_METADATA['title'])} — Student Goal Assessment Report"
    )
    lines.append("")
    lines.append(
        "> **Automated LLM Assessor & Grading Pipeline Notice**: This report contains live verification "
        "evidence for a specific **Lab Goal**, followed by a canonical JSON payload and an "
        "**asymmetric `RS256` Google-signed OIDC JWT (`id_token`)** that cryptographically binds the "
        "student's identity, GCP project, `lab_id`, `goal_id`, submission nonce, and the `SHA-256` "
        "digest of the assessment evidence."
    )
    lines.append("")
    lines.append("## 1. Executive Summary & Student Identity")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| :--- | :--- |")
    lines.append(
        f"| **Assessed Lab (`lab_id`)** | `{meta.get('lab_id', 'lab_2')}` — **[{meta.get('lab_number', 2)}] {meta.get('lab_title', '')}** |"
    )
    lines.append(
        f"| **Assessed Goal (`goal_id`)** | `{meta.get('goal_id', 'goal-1-environment-setup')}` — **{meta.get('goal_title', '')}** |"
    )
    lines.append(f"| **Goal Number** | `Goal {meta.get('goal_number', 1)}` |")
    lines.append(f"| **Submission Nonce (`submission_id`)** | `{meta.get('submission_id', '')}` |")
    lines.append(f"| **Student Identifier** | `{student['student_id']}` |")
    lines.append(
        f"| **Google-Verified OAuth Principal** | `{student['authenticated_principal_email']}` (sub: `{student['authenticated_principal_sub']}`) |"
    )
    lines.append(
        f"| **GCP Project ID / Number** | `{project['project_id']}` (`{project['project_number']}`) |"
    )
    lines.append(f"| **Generated Timestamp (UTC)** | `{meta['generated_at_utc']}` |")
    lines.append(
        f"| **Goal Score** | **{summary['earned_points']} / {summary['max_points']} ({summary['percentage']}%)** |"
    )
    lines.append(
        f"| **Checks Passed** | **{summary['passed_checks']} / {summary['total_checks']}** ({summary['overall_status']}) |"
    )
    lines.append(f"| **Canonical Evidence `SHA-256`** | `{payload_sha256}` |")
    lines.append(
        f"| **Cryptographic Attestation Status** | `{attestation.get('status', 'UNKNOWN')}` (kid: `{attestation.get('jwt_header', {}).get('kid', 'N/A')}`) |"
    )
    lines.append("")

    lines.append("## 2. Goal Step Summary Scorecard")
    lines.append("")
    lines.append("| Step ID | Step | Passed Checks | Score | Status |")
    lines.append("| :---: | :--- | :---: | :---: | :---: |")
    for s in summary.get("step_breakdown", []):
        status_badge = "PASS" if s["earned_points"] == s["max_points"] else "PARTIAL/FAIL"
        lines.append(
            f"| `{s['step_id']}` | **{s['step_title']}** | {s['passed_checks']}/{s['total_checks']} | **{s['earned_points']} / {s['max_points']}** | `{status_badge}` |"
        )
    lines.append("")

    lines.append("## 3. Detailed Verification Checklist")
    lines.append("")
    lines.append("| ID | Step | Check | Status | Points | Summary |")
    lines.append("| :---: | :--- | :--- | :---: | :---: | :--- |")
    for c in checks:
        lines.append(
            f"| `{c['check_id']}` | {c.get('step', c['pillar'])} | {c['title']} | **{c['status']}** | "
            f"`{c['earned_points']}/{c['max_points']}` | {c['summary']} |"
        )
    lines.append("")

    lines.append("## 4. Detailed Evidence by Check")
    lines.append("")
    for c in checks:
        lines.append(f"### Check {c['check_id']} — {c['title']} (`{c['status']}`, {c['earned_points']}/{c['max_points']} pts)")
        lines.append(f"- **Step**: {c.get('step', c['pillar'])} (`{c.get('step_id', '')}`)")
        lines.append(f"- **Summary**: {c['summary']}")
        lines.append("- **Collected Evidence**:")
        lines.append("```json")
        lines.append(json.dumps(c["evidence"], indent=2, sort_keys=True))
        lines.append("```")
        lines.append("")

    lines.append("## 5. Instructions for the Web Assessor & ADK Grading Agent")
    lines.append("")
    lines.append(
        "1. **Verify Cryptographic Integrity & Anti-Cheat Binding First**:\n"
        "   - Extract the raw JSON string between `<!-- BEGIN_CANONICAL_ASSESSMENT_JSON -->` and `<!-- END_CANONICAL_ASSESSMENT_JSON -->`.\n"
        "   - Parse the JSON and re-serialize it canonically (`json.dumps(obj, sort_keys=True, separators=(',', ':'))`), then compute its `SHA-256` hex digest.\n"
        "   - Extract the Google-signed JWT between `<!-- BEGIN_GOOGLE_OIDC_JWT -->` and `<!-- END_GOOGLE_OIDC_JWT -->`.\n"
        "   - Verify the JWT's `RS256` signature against Google's public certs (`https://www.googleapis.com/oauth2/v3/certs`).\n"
        "   - Confirm that the `aud` claim inside the Google-signed JWT matches the student's `project_id`, `principal`, `student`, `lab` (`lab_id`), `goal` (`goal_id`), `nonce` (`submission_id`), and the recomputed `sha256` digest, and that `email` ends with `@<project_id>.iam.gserviceaccount.com` and matches `aud.signer`.\n"
        "   - If the `sha256` in the signed JWT does not match the report's JSON payload, or if `project_id` belongs to a different student in `students`, **flag the submission as INVALID / TAMPERED**.\n"
        "2. **Record Goal-Scoped Grade (`HIGHEST` Score Retention Policy)**:\n"
        "   - Grade and register this submission solely under `goal_id` (`student_goal_grades` keyed by `(student_id, goal_id)`).\n"
        "   - Do **not** overwrite or invalidate previously completed goals.\n"
        "   - If the student has an existing valid score for this same `goal_id`, retain the **highest valid score** (`MAX(existing_score, new_score)`)."
    )
    lines.append("")

    lines.append("## 6. Canonical Assessment Evidence Payload (Machine-Verifiable)")
    lines.append("")
    lines.append("<!-- BEGIN_CANONICAL_ASSESSMENT_JSON -->")
    lines.append("```json")
    lines.append(canonical_json_str)
    lines.append("```")
    lines.append("<!-- END_CANONICAL_ASSESSMENT_JSON -->")
    lines.append("")

    lines.append("## 7. Cryptographic Identity & Anti-Cheat Attestation (Google-Signed RS256 OIDC JWT)")
    lines.append("")
    lines.append(f"- **Canonical Payload `SHA-256`**: `{payload_sha256}`")
    lines.append(f"- **Signed `aud` Claim**: `{attestation.get('audience', '')}`")
    lines.append(f"- **Google Signer Identity (`email`)**: `{attestation.get('signer_service_account', '')}`")
    lines.append(
        f"- **Google Public Key ID (`kid`)**: `{attestation.get('jwt_header', {}).get('kid', '')}` (`alg: {attestation.get('jwt_header', {}).get('alg', '')}`)"
    )
    lines.append("")
    lines.append("### Raw Google-Signed OIDC JWT (`id_token`)")
    lines.append("<!-- BEGIN_GOOGLE_OIDC_JWT -->")
    lines.append("```text")
    lines.append(attestation.get("id_token", ""))
    lines.append("```")
    lines.append("<!-- END_GOOGLE_OIDC_JWT -->")
    lines.append("")
    lines.append("### Decoded JWT Header & Payload (For Inspection)")
    lines.append("```json")
    lines.append(
        json.dumps(
            {
                "header": attestation.get("jwt_header", {}),
                "payload": attestation.get("jwt_payload", {}),
            },
            indent=2,
            sort_keys=True,
        )
    )
    lines.append("```")
    lines.append("")

    return "\n".join(lines)


def _state_file_path(repo_root: Path) -> Path:
    return repo_root / ".agents" / "skills" / "verify-deployment" / ".assessment_state.json"


def _load_assessment_state(repo_root: Path) -> Dict[str, Any]:
    state_path = _state_file_path(repo_root)
    state: Dict[str, Any] = {
        "enrollment_key": "",
        "student_id": "",
        "submit_url": "",
        "project_id": "",
        "completed_goals": {},
    }
    if state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state.update(loaded)
                if not isinstance(state.get("completed_goals"), dict):
                    state["completed_goals"] = {}
        except Exception:
            pass

    completed = state.setdefault("completed_goals", {})
    for gid in GOAL_REGISTRY:
        if gid in completed:
            continue
        rpt = repo_root / f"assessment_report_{gid}.md"
        if rpt.is_file():
            try:
                raw_md = rpt.read_text(encoding="utf-8")
                m = re.search(
                    r"<!-- BEGIN_CANONICAL_ASSESSMENT_JSON -->\s*```json\s*(\{.*?\})\s*```\s*<!-- END_CANONICAL_ASSESSMENT_JSON -->",
                    raw_md,
                    re.DOTALL,
                )
                if m:
                    payload = json.loads(m.group(1))
                    summary = payload.get("summary", {})
                    if summary.get("overall_status") == "PASS":
                        default_goal_max = GOAL_REGISTRY[gid].get("max_points", 100)
                        completed[gid] = {
                            "completed_at_utc": payload.get("metadata", {}).get("generated_at_utc", ""),
                            "earned_points": summary.get("earned_points", default_goal_max),
                            "max_points": summary.get("max_points", default_goal_max),
                            "report_path": str(rpt.name),
                        }
                        if not state.get("student_id"):
                            state["student_id"] = payload.get("student_identity", {}).get("student_id", "")
                        if not state.get("project_id"):
                            state["project_id"] = payload.get("project", {}).get("project_id", "")
            except Exception:
                pass
    return state


def _save_assessment_state(repo_root: Path, state: Dict[str, Any]) -> None:
    state_path = _state_file_path(repo_root)
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except Exception:
        pass


def _resolve_next_uncompleted_goal(state: Dict[str, Any]) -> str:
    completed = state.get("completed_goals") or {}
    implemented_goals = [
        gid for gid, gdef in GOAL_REGISTRY.items() if gdef.get("implemented", False)
    ]
    for gid in implemented_goals:
        if gid not in completed:
            return gid
    return implemented_goals[-1] if implemented_goals else "goal-1-environment-setup"


# ============================================================================
# GOAL 1: GOOGLE CLOUD INFRASTRUCTURE & WIZ MCP SETUP (COLLAPSED MODE)
# ============================================================================
def _first_of(data: Dict[str, Any], *keys: str) -> str:
    for k in keys:
        val = data.get(k)
        if val is not None and str(val).strip() != "":
            return str(val).strip()
    return ""


def _extract_wiz_nodes(items: List[Dict[str, Any]], *container_keys: str) -> List[Dict[str, Any]]:
    """Extracts graph entity node dictionaries from Wiz MCP JSON-RPC tool response envelopes."""
    nodes: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        found = None
        for key in container_keys:
            container = item.get(key)
            if isinstance(container, dict) and isinstance(container.get("nodes"), list):
                found = container["nodes"]
                break
        if found is None:
            found = item.get("nodes") if isinstance(item.get("nodes"), list) else ([item] if "id" in item else [])
        nodes.extend(n for n in found if isinstance(n, dict))
    return nodes


def _wiz_mcp_call_tool(
    mcp_url: str,
    headers: Dict[str, str],
    session_id: str,
    req_id: int,
    tool_name: str,
    parameters: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Invokes a Wiz MCP tool via JSON-RPC `tools/call` (`execute`) and parses returned JSON blocks."""
    call_url = mcp_url
    if session_id and "sessionId=" not in call_url:
        sep = "&" if "?" in call_url else "?"
        call_url = f"{call_url}{sep}sessionId={urllib.parse.quote(session_id)}"
    call_headers = dict(headers)
    if session_id:
        for k in ("Mcp-Session-Id", "mcp-session-id", "X-Session-Id"):
            call_headers[k] = session_id

    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": "execute",
            "arguments": {"tool_name": tool_name, "parameters": parameters},
        },
    }
    req = urllib.request.Request(
        url=call_url,
        data=json.dumps(payload).encode("utf-8"),
        headers=call_headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25, context=_SSL_CTX) as resp:
            if resp.status != 200:
                return []
            raw = resp.read().decode("utf-8", errors="replace")
            envelopes: List[Dict[str, Any]] = []
            try:
                direct = json.loads(raw)
                if isinstance(direct, dict):
                    envelopes.append(direct)
            except Exception:
                for line in raw.splitlines():
                    cand = line[len("data:"):].strip() if line.startswith("data:") else line.strip()
                    if cand.startswith("{"):
                        try:
                            parsed_line = json.loads(cand)
                            if isinstance(parsed_line, dict):
                                envelopes.append(parsed_line)
                        except Exception:
                            pass

            parsed_items: List[Dict[str, Any]] = []
            for env_obj in envelopes:
                for item in (env_obj.get("result") or {}).get("content") or []:
                    if not isinstance(item, dict):
                        continue
                    text_content = str(item.get("text") or "").strip()
                    if not text_content:
                        continue
                    try:
                        parsed = json.loads(text_content)
                        if isinstance(parsed, list):
                            parsed_items.extend(x for x in parsed if isinstance(x, dict))
                        elif isinstance(parsed, dict):
                            parsed_items.append(parsed)
                    except Exception:
                        parsed_items.append({"raw_text": text_content[:300]})
            return parsed_items
    except Exception:
        return []


def _discover_student_github_targets(
    project_id: str,
    auth_headers: Dict[str, str],
    repo_root: Path,
    pool_id: str = "codemender-pool",
    provider_id: str = "github-provider",
) -> Tuple[List[str], List[str]]:
    """
    Dynamically discovers the student's GitHub repository and owner names from their
    live GCP WIF configuration, environment variables, or local git remote (zero hardcoding).
    Returns (candidate_repos, candidate_owners).
    """
    repos: List[str] = []
    owners: List[str] = []

    def _add_repo(r: str) -> None:
        val = r.strip().strip("/")
        if val.endswith(".git"):
            val = val[:-4]
        if "/" in val and val not in repos:
            repos.append(val)
            owner_part = val.split("/", 1)[0].strip()
            if owner_part and owner_part not in owners:
                owners.append(owner_part)

    def _add_owner(o: str) -> None:
        val = o.strip().strip("/'\"")
        if val and "/" not in val and val not in owners:
            owners.append(val)

    for env_k in ("TARGET_REPO", "GITHUB_REPO"):
        if os.environ.get(env_k):
            _add_repo(os.environ[env_k])
    if os.environ.get("GITHUB_OWNER"):
        _add_owner(os.environ["GITHUB_OWNER"])

    # Inspect runner and builder SA WIF bindings
    for sa_prefix in ("codemender-slim-runner", "codemender-slim-builder"):
        sa_email = f"{sa_prefix}@{project_id}.iam.gserviceaccount.com"
        st_sa, data_sa, _ = _http_json(
            f"https://iam.googleapis.com/v1/projects/{project_id}/serviceAccounts/{urllib.parse.quote(sa_email)}:getIamPolicy",
            method="POST",
            headers=auth_headers,
            body={},
        )
        if st_sa == 200 and isinstance(data_sa, dict):
            for b in data_sa.get("bindings", []):
                if b.get("role") == "roles/iam.workloadIdentityUser":
                    for m in b.get("members") or []:
                        m_str = str(m)
                        if "/attribute.repository/" in m_str:
                            _add_repo(m_str.split("/attribute.repository/", 1)[1])
                        elif "/attribute.repository_owner/" in m_str:
                            _add_owner(m_str.split("/attribute.repository_owner/", 1)[1])

    # Inspect WIF OIDC provider attributeCondition
    url_prov = (
        f"https://iam.googleapis.com/v1/projects/{urllib.parse.quote(project_id)}"
        f"/locations/global/workloadIdentityPools/{urllib.parse.quote(pool_id)}"
        f"/providers/{urllib.parse.quote(provider_id)}"
    )
    st_p, data_p, _ = _http_json(url_prov, headers=auth_headers)
    if st_p == 200 and isinstance(data_p, dict):
        cond = str(data_p.get("attributeCondition") or "")
        for m_owner in re.findall(r"repository_owner\s*==\s*['\"]([^'\"]+)['\"]", cond):
            _add_owner(m_owner)
        for m_repo in re.findall(r"repository\s*==\s*['\"]([^'\"]+/[^'\"]+)['\"]", cond):
            _add_repo(m_repo)

    # Fallback: check local git remote origin
    git_cfg = repo_root / ".git" / "config"
    if git_cfg.is_file():
        try:
            raw_git = git_cfg.read_text(encoding="utf-8", errors="ignore")
            for m_url in re.findall(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", raw_git):
                _add_repo(m_url)
        except Exception:
            pass

    return repos, owners


def _verify_wiz_mcp_and_target_repo_context(
    mcp_url: str,
    client_id: str,
    client_secret: str,
    datacenter: str,
    candidate_repos: List[str],
    candidate_owners: List[str],
) -> Dict[str, Any]:
    """
    Authenticates to Wiz MCP using the Secret Manager credentials, discovers the student's
    target VCS repository/branch in Wiz without hardcoded names, and fetches sample security
    findings (vulnerabilities, SAST, or secrets) for that repository from Wiz.
    """
    if not mcp_url or not client_id or not client_secret or not datacenter:
        return {
            "connected": False,
            "target_repo_found": False,
            "sample_info_retrieved": False,
            "http_status": 0,
            "error": "Missing required Wiz MCP credentials (client_id, client_secret, datacenter, or mcp_url).",
        }

    base_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Wiz-Client-Id": client_id,
        "Wiz-Client-Secret": client_secret,
        "Wiz-DataCenter": datacenter,
    }
    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"roots": {"listChanged": True}},
            "clientInfo": {"name": "codemender-grading-verifier", "version": "1.0.0"},
        },
    }
    req = urllib.request.Request(
        url=mcp_url,
        data=json.dumps(init_payload).encode("utf-8"),
        headers=base_headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20, context=_SSL_CTX) as resp:
            status = resp.status
            session_id = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id") or ""
            raw = resp.read().decode("utf-8", errors="replace")
            has_jsonrpc_error = False
            for line in raw.splitlines():
                candidate = line[len("data:"):].strip() if line.startswith("data:") else line.strip()
                if candidate.startswith("{"):
                    try:
                        parsed = json.loads(candidate)
                        if isinstance(parsed, dict):
                            if parsed.get("error"):
                                has_jsonrpc_error = True
                            res_obj = parsed.get("result") or {}
                            if isinstance(res_obj, dict):
                                session_id = session_id or str(res_obj.get("sessionId") or "")
                    except Exception:
                        pass
            if status != 200 or has_jsonrpc_error:
                return {
                    "connected": False,
                    "target_repo_found": False,
                    "sample_info_retrieved": False,
                    "http_status": status,
                    "error": f"JSON-RPC error returned by {mcp_url} during initialize.",
                }
    except urllib.error.HTTPError as err:
        return {
            "connected": False,
            "target_repo_found": False,
            "sample_info_retrieved": False,
            "http_status": err.code,
            "error": f"Wiz MCP returned HTTP {err.code} during initialize handshake.",
        }
    except Exception as exc:
        return {
            "connected": False,
            "target_repo_found": False,
            "sample_info_retrieved": False,
            "http_status": 0,
            "error": f"Could not reach Wiz MCP at {mcp_url}: {exc}",
        }

    # Send notifications/initialized
    if session_id:
        notif_headers = dict(base_headers)
        for k in ("Mcp-Session-Id", "mcp-session-id", "X-Session-Id"):
            notif_headers[k] = session_id
        try:
            notif_req = urllib.request.Request(
                url=mcp_url,
                data=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}).encode("utf-8"),
                headers=notif_headers,
                method="POST",
            )
            with urllib.request.urlopen(notif_req, timeout=10, context=_SSL_CTX):
                pass
        except Exception:
            pass

    # Query Wiz MCP `list_cloud_resources` using dynamically discovered repo/owner candidates
    search_terms: List[str] = []
    for r in candidate_repos:
        if r not in search_terms:
            search_terms.append(r)
    for o in candidate_owners:
        if o not in search_terms:
            search_terms.append(o)

    req_id = 2
    matched_nodes: List[Dict[str, Any]] = []
    matched_search_term = ""

    for term in search_terms:
        req_id += 1
        items = _wiz_mcp_call_tool(
            mcp_url=mcp_url,
            headers=base_headers,
            session_id=session_id,
            req_id=req_id,
            tool_name="list_cloud_resources",
            parameters={"search": term, "type_equals": ["REPOSITORY", "REPOSITORY_BRANCH"], "first": 20},
        )
        nodes = _extract_wiz_nodes(items, "cloudResourcesV2", "graphEntities")
        if nodes:
            matched_nodes = nodes
            matched_search_term = term
            break

    # Fallback if no owner-specific search matched: query repository resources in the tenant
    if not matched_nodes:
        req_id += 1
        items = _wiz_mcp_call_tool(
            mcp_url=mcp_url,
            headers=base_headers,
            session_id=session_id,
            req_id=req_id,
            tool_name="list_cloud_resources",
            parameters={"type_equals": ["REPOSITORY", "REPOSITORY_BRANCH"], "first": 20},
        )
        matched_nodes = _extract_wiz_nodes(items, "cloudResourcesV2", "graphEntities")
        matched_search_term = "tenant:REPOSITORY"

    branch_ids: List[str] = []
    repo_ids: List[str] = []
    sample_resources: List[Dict[str, str]] = []
    for node in matched_nodes:
        nid = str(node.get("id") or "")
        ntype = str(node.get("type") or "").upper()
        nname = str(node.get("name") or "")
        if not nid:
            continue
        if len(sample_resources) < 5:
            sample_resources.append({"id": nid, "type": ntype, "name": nname})
        if "BRANCH" in ntype:
            branch_ids.append(nid)
        elif "REPO" in ntype:
            repo_ids.append(nid)

    # Retrieve sample security findings for the target repository from Wiz
    target_resource_ids = branch_ids + repo_ids
    sample_vulns: List[Dict[str, Any]] = []
    sample_sast: List[Dict[str, Any]] = []
    sample_secrets: List[Dict[str, Any]] = []

    if branch_ids:
        req_id += 1
        v_items = _wiz_mcp_call_tool(
            mcp_url=mcp_url,
            headers=base_headers,
            session_id=session_id,
            req_id=req_id,
            tool_name="list_vulnerability_findings",
            parameters={"asset_id": branch_ids[:5], "status": ["OPEN", "IN_PROGRESS"], "first": 5},
        )
        sample_vulns = _extract_wiz_nodes(v_items, "vulnerabilityFindings")
    if not sample_vulns and repo_ids:
        req_id += 1
        v_items = _wiz_mcp_call_tool(
            mcp_url=mcp_url,
            headers=base_headers,
            session_id=session_id,
            req_id=req_id,
            tool_name="list_vulnerability_findings",
            parameters={"vcs_repository_id": repo_ids[:5], "status": ["OPEN", "IN_PROGRESS"], "first": 5},
        )
        sample_vulns = _extract_wiz_nodes(v_items, "vulnerabilityFindings")

    if target_resource_ids:
        req_id += 1
        sast_items = _wiz_mcp_call_tool(
            mcp_url=mcp_url,
            headers=base_headers,
            session_id=session_id,
            req_id=req_id,
            tool_name="list_sast_findings",
            parameters={"resource_id": target_resource_ids[:5], "status": ["OPEN", "IN_PROGRESS"], "first": 5},
        )
        sample_sast = _extract_wiz_nodes(sast_items, "sastFindings")

        req_id += 1
        sec_items = _wiz_mcp_call_tool(
            mcp_url=mcp_url,
            headers=base_headers,
            session_id=session_id,
            req_id=req_id,
            tool_name="list_secret_findings",
            parameters={"resource_id": target_resource_ids[:5], "status": ["OPEN", "IN_PROGRESS"], "limit": 5},
        )
        sample_secrets = _extract_wiz_nodes(sec_items, "secretInstances")

    target_repo_found = len(matched_nodes) > 0
    total_sample_findings = len(sample_vulns) + len(sample_sast) + len(sample_secrets)
    sample_info_retrieved = target_repo_found and (total_sample_findings > 0 or len(sample_resources) > 0)

    return {
        "connected": True,
        "http_status": 200,
        "has_session_id": bool(session_id),
        "discovered_search_query": matched_search_term,
        "candidate_owners": candidate_owners,
        "candidate_repos": candidate_repos,
        "target_repo_found": target_repo_found,
        "matched_resource_count": len(matched_nodes),
        "sample_resources": sample_resources,
        "sample_counts": {
            "vulnerabilities": len(sample_vulns),
            "sast_findings": len(sample_sast),
            "secret_findings": len(sample_secrets),
        },
        "sample_findings_preview": [
            {
                "domain": "VULNERABILITY",
                "name": str(v.get("name") or ""),
                "severity": str(v.get("severity") or ""),
                "package": str(v.get("detailedName") or v.get("packageName") or ""),
            }
            for v in sample_vulns[:2]
        ]
        + [
            {
                "domain": "SAST",
                "name": str(s.get("name") or s.get("title") or ""),
                "severity": str(s.get("severity") or ""),
            }
            for s in sample_sast[:2]
        ]
        + [
            {
                "domain": "SECRET",
                "name": str(sc.get("name") or sc.get("type") or ""),
                "severity": str(sc.get("severity") or ""),
            }
            for sc in sample_secrets[:2]
        ],
        "sample_info_retrieved": sample_info_retrieved,
        "error": "" if sample_info_retrieved else "Connected to Wiz MCP, but no repository resources were returned by list_cloud_resources.",
    }


def run_goal_1_environment_setup_checks(
    project_id: str,
    project_number: str,
    auth_headers: Dict[str, str],
    repo_root: Path,
) -> List[Dict[str, Any]]:
    """Verifies Goal 1: Google Cloud Infrastructure & Wiz MCP Setup (--collapsed mode)."""
    checks: List[Dict[str, Any]] = []
    region = os.environ.get("GCP_REGION") or os.environ.get("REGION") or "us-central1"
    builder_sa_email = f"codemender-slim-builder@{project_id}.iam.gserviceaccount.com"
    runner_sa_email = f"codemender-slim-runner@{project_id}.iam.gserviceaccount.com"
    secret_name = os.environ.get("WIZ_SECRET_NAME") or "wiz-mcp-config"
    bucket_name = f"{project_id}-codemender-artifacts"
    job_name = os.environ.get("JOB_NAME") or "wiz-codemender-slim"

    # -------------------------------------------------------------------------
    # STEP 1: Core GCP APIs, Service Accounts & Least-Privilege IAM (5 pts)
    # -------------------------------------------------------------------------
    print("[2/5] Checking Goal 1 / Step 1: Core GCP APIs, Service Accounts & Least-Privilege IAM...")
    p1_name = "Pillar 1: Core GCP APIs, Service Accounts & Least-Privilege IAM"

    # Check 1.1: Required Google Cloud APIs Enabled (2 pts)
    enabled_apis: Set[str] = set()
    page_token = ""
    while True:
        api_url = (
            f"https://serviceusage.googleapis.com/v1/projects/{urllib.parse.quote(project_id)}"
            f"/services?filter=state:ENABLED&pageSize=200"
        )
        if page_token:
            api_url += f"&pageToken={urllib.parse.quote(page_token)}"
        st_api, data_api, _ = _http_json(api_url, headers=auth_headers)
        if st_api != 200 or not isinstance(data_api, dict):
            break
        for svc in data_api.get("services", []):
            cfg = svc.get("config") or {}
            svc_name = str(cfg.get("name") or svc.get("name", "").split("/")[-1])
            if svc_name:
                enabled_apis.add(svc_name)
        page_token = str(data_api.get("nextPageToken") or "")
        if not page_token:
            break

    missing_apis = [api for api in EXPECTED_COLLAPSED_APIS if api not in enabled_apis]
    apis_ok = len(missing_apis) == 0
    checks.append(
        make_check(
            check_id="1.1",
            pillar=p1_name,
            title="Required Google Cloud APIs Enabled (Collapsed Mode)",
            passed=apis_ok,
            max_points=2,
            earned_points=2 if apis_ok else 0,
            summary=(
                f"All {len(EXPECTED_COLLAPSED_APIS)} required Google Cloud APIs are ENABLED."
                if apis_ok
                else f"Missing enabled APIs: {', '.join(missing_apis)}"
            ),
            evidence={
                "expected_apis": EXPECTED_COLLAPSED_APIS,
                "enabled_expected_apis": sorted(api for api in EXPECTED_COLLAPSED_APIS if api in enabled_apis),
                "missing_apis": missing_apis,
            },
        )
    )

    # Check 1.2: Builder & Runner Service Accounts + Project IAM Roles (3 pts)
    url_builder_sa = (
        f"https://iam.googleapis.com/v1/projects/{project_id}/serviceAccounts/"
        f"{urllib.parse.quote(builder_sa_email)}"
    )
    st_bsa, data_bsa, _ = _http_json(url_builder_sa, headers=auth_headers)
    builder_sa_active = (
        st_bsa == 200 and isinstance(data_bsa, dict) and not data_bsa.get("disabled", False)
    )

    url_runner_sa = (
        f"https://iam.googleapis.com/v1/projects/{project_id}/serviceAccounts/"
        f"{urllib.parse.quote(runner_sa_email)}"
    )
    st_rsa, data_rsa, _ = _http_json(url_runner_sa, headers=auth_headers)
    runner_sa_active = (
        st_rsa == 200 and isinstance(data_rsa, dict) and not data_rsa.get("disabled", False)
    )

    st_iam, data_iam, _ = _http_json(
        f"https://cloudresourcemanager.googleapis.com/v1/projects/{urllib.parse.quote(project_id)}:getIamPolicy",
        method="POST",
        headers=auth_headers,
        body={"options": {"requestedPolicyVersion": 3}},
    )
    builder_roles: Set[str] = set()
    runner_roles: Set[str] = set()
    if st_iam == 200 and isinstance(data_iam, dict):
        builder_member = f"serviceAccount:{builder_sa_email}"
        runner_member = f"serviceAccount:{runner_sa_email}"
        for b in data_iam.get("bindings", []):
            role = str(b.get("role") or "")
            members = set(b.get("members") or [])
            if builder_member in members:
                builder_roles.add(role)
            if runner_member in members:
                runner_roles.add(role)

    has_builder_ar_role = bool(
        {"roles/artifactregistry.writer", "roles/artifactregistry.admin", "roles/editor", "roles/owner"}
        & builder_roles
    )
    missing_runner_roles = [r for r in EXPECTED_RUNNER_ROLES if r not in runner_roles]
    iam_ok = builder_sa_active and runner_sa_active and has_builder_ar_role and not missing_runner_roles

    checks.append(
        make_check(
            check_id="1.2",
            pillar=p1_name,
            title="Builder & Runner Service Accounts + Least-Privilege Project IAM Roles",
            passed=iam_ok,
            max_points=3,
            earned_points=3 if iam_ok else 0,
            summary=(
                "Both `codemender-slim-builder` and `codemender-slim-runner` exist and hold all required least-privilege IAM roles."
                if iam_ok
                else (
                    f"SA/IAM check incomplete (builder_sa={builder_sa_active}, runner_sa={runner_sa_active}, "
                    f"builder_ar_writer={has_builder_ar_role}, missing_runner_roles={missing_runner_roles})."
                )
            ),
            evidence={
                "builder_sa_email": builder_sa_email,
                "builder_sa_active": builder_sa_active,
                "builder_roles": sorted(builder_roles),
                "has_builder_artifactregistry_writer": has_builder_ar_role,
                "runner_sa_email": runner_sa_email,
                "runner_sa_active": runner_sa_active,
                "runner_roles": sorted(runner_roles),
                "expected_runner_roles": EXPECTED_RUNNER_ROLES,
                "missing_runner_roles": missing_runner_roles,
            },
        )
    )

    # -------------------------------------------------------------------------
    # STEP 2: Secret Manager (`wiz-mcp-config`) Provisioned (5 pts) — Pure GCP
    # -------------------------------------------------------------------------
    print("[3/5] Checking Goal 1 / Step 2: Secret Manager (wiz-mcp-config) Provisioned...")
    p2_name = "Pillar 2: Secret Manager (wiz-mcp-config) Provisioned"

    # Check 2.1: Secret Manager (`wiz-mcp-config`) & Payload Schema (5 pts)
    url_sec = (
        f"https://secretmanager.googleapis.com/v1/projects/{urllib.parse.quote(project_id)}"
        f"/secrets/{urllib.parse.quote(secret_name)}"
    )
    st_sec, _, _ = _http_json(url_sec, headers=auth_headers)
    secret_exists = st_sec == 200

    url_ver = f"{url_sec}/versions/latest:access"
    st_ver, data_ver, _ = _http_json(url_ver, headers=auth_headers)
    wiz_cid = ""
    wiz_csec = ""
    wiz_dc = ""
    wiz_mcp_url = ""
    valid_json_schema = False

    if st_ver == 200 and isinstance(data_ver, dict):
        b64_data = str((data_ver.get("payload") or {}).get("data") or "")
        if b64_data:
            try:
                raw_sec = base64.b64decode(b64_data).decode("utf-8")
                sec_obj = json.loads(raw_sec)
                if isinstance(sec_obj, dict):
                    wiz_cid = _first_of(sec_obj, "client_id", "Wiz-Client-Id", "Wiz_Client_Id", "clientId")
                    wiz_csec = _first_of(sec_obj, "client_secret", "Wiz-Client-Secret", "Wiz_Client_Secret", "clientSecret")
                    wiz_dc = _first_of(sec_obj, "datacenter", "Wiz-DataCenter", "data_center")
                    wiz_mcp_url = _first_of(sec_obj, "mcp_url", "mcpUrl", "WIZ_MCP_URL", "url")
                    valid_json_schema = bool(wiz_cid and wiz_csec and wiz_dc and wiz_mcp_url)
            except Exception:
                valid_json_schema = False

    sec_schema_ok = secret_exists and valid_json_schema
    checks.append(
        make_check(
            check_id="2.1",
            pillar=p2_name,
            title=f"Secret Manager (`{secret_name}`) Provisioned & Valid JSON Schema",
            passed=sec_schema_ok,
            max_points=5,
            earned_points=5 if sec_schema_ok else 0,
            summary=(
                f"Secret `{secret_name}` exists in Secret Manager with non-empty `client_id`, `client_secret`, `datacenter` (`{wiz_dc}`), and `mcp_url` (`{wiz_mcp_url}`). (Live Wiz MCP auth is validated in Goal 2.)"
                if sec_schema_ok
                else (
                    f"Secret `{secret_name}` is missing or lacks required JSON keys "
                    f"(exists={secret_exists}, has_client_id={bool(wiz_cid)}, has_client_secret={bool(wiz_csec)}, "
                    f"has_datacenter={bool(wiz_dc)}, has_mcp_url={bool(wiz_mcp_url)})."
                )
            ),
            evidence={
                "secret_name": secret_name,
                "secret_exists": secret_exists,
                "version_access_http_status": st_ver,
                "has_client_id": bool(wiz_cid),
                "has_client_secret": bool(wiz_csec),
                "datacenter": wiz_dc,
                "mcp_url": wiz_mcp_url,
                "valid_json_schema": valid_json_schema,
            },
        )
    )

    # -------------------------------------------------------------------------
    # STEP 3: Artifact Registry, Scan Artifacts Bucket & Cloud Run Job (5 pts)
    # -------------------------------------------------------------------------
    print("[4/5] Checking Goal 1 / Step 3: Artifact Registry, Scan Artifacts Bucket & Cloud Run Worker Job...")
    p3_name = "Pillar 3: Artifact Registry, Scan Artifacts Bucket & Cloud Run Worker Job"

    # Check 3.1: Artifact Registry (`wiz-codemender-images`) & Scan Artifacts Bucket (2 pts)
    ar_repo_name = os.environ.get("AR_REPO") or "wiz-codemender-images"
    ar_found = False
    ar_format = ""
    for cand_ar in (ar_repo_name, "codemender-workers"):
        url_ar = (
            f"https://artifactregistry.googleapis.com/v1/projects/{urllib.parse.quote(project_id)}"
            f"/locations/{urllib.parse.quote(region)}/repositories/{urllib.parse.quote(cand_ar)}"
        )
        st_ar, data_ar, _ = _http_json(url_ar, headers=auth_headers)
        if st_ar == 200 and isinstance(data_ar, dict):
            ar_found = True
            ar_repo_name = cand_ar
            ar_format = str(data_ar.get("format") or "")
            break

    ar_ok = ar_found and ar_format.upper() == "DOCKER"

    url_bkt = f"https://storage.googleapis.com/storage/v1/b/{urllib.parse.quote(bucket_name)}?projection=full"
    st_bkt, data_bkt, _ = _http_json(url_bkt, headers=auth_headers)
    bkt_exists = st_bkt == 200 and isinstance(data_bkt, dict)
    bkt_project_num = str((data_bkt or {}).get("projectNumber") or "") if bkt_exists else ""
    bkt_owned_by_project = bool(bkt_exists and (not project_number or project_number == "unknown" or bkt_project_num == str(project_number)))
    ubla_enabled = bool(
        ((data_bkt or {}).get("iamConfiguration") or {})
        .get("uniformBucketLevelAccess", {})
        .get("enabled", False)
    ) if bkt_exists else False

    lifecycle_rules = ((data_bkt or {}).get("lifecycle") or {}).get("rule", []) if bkt_exists else []
    has_delete_lifecycle = any(
        isinstance(r, dict)
        and str((r.get("action") or {}).get("type") or "").lower() == "delete"
        and int((r.get("condition") or {}).get("age") or 0) >= 1
        for r in lifecycle_rules
    )

    url_bkt_iam = f"https://storage.googleapis.com/storage/v1/b/{urllib.parse.quote(bucket_name)}/iam"
    st_biam, data_biam, _ = _http_json(url_bkt_iam, headers=auth_headers)
    runner_has_bucket_iam = False
    if st_biam == 200 and isinstance(data_biam, dict):
        runner_member = f"serviceAccount:{runner_sa_email}"
        for b in data_biam.get("bindings", []):
            role = str(b.get("role") or "")
            members = set(b.get("members") or [])
            if runner_member in members and role in ("roles/storage.objectUser", "roles/storage.objectAdmin", "roles/storage.admin"):
                runner_has_bucket_iam = True
                break
    if not runner_has_bucket_iam and ({"roles/storage.objectUser", "roles/storage.objectAdmin", "roles/storage.admin"} & runner_roles):
        runner_has_bucket_iam = True

    step3_1_ok = (
        ar_ok
        and bkt_exists
        and bkt_owned_by_project
        and ubla_enabled
        and has_delete_lifecycle
        and runner_has_bucket_iam
    )
    checks.append(
        make_check(
            check_id="3.1",
            pillar=p3_name,
            title=f"Artifact Registry (`{ar_repo_name}`) & Scan Artifacts Bucket (`gs://{bucket_name}`)",
            passed=step3_1_ok,
            max_points=2,
            earned_points=2 if step3_1_ok else 0,
            summary=(
                f"Docker Artifact Registry `{ar_repo_name}` and scan artifacts bucket `gs://{bucket_name}` (UBLA, 1-day TTL, runner `roles/storage.objectUser`) are properly configured."
                if step3_1_ok
                else (
                    f"Storage/Registry check incomplete (ar_docker={ar_ok}, bucket_exists={bkt_exists}, "
                    f"owned_by_project={bkt_owned_by_project}, ubla={ubla_enabled}, "
                    f"lifecycle_delete={has_delete_lifecycle}, runner_objectUser={runner_has_bucket_iam})."
                )
            ),
            evidence={
                "artifact_registry_repo": ar_repo_name,
                "artifact_registry_found": ar_found,
                "artifact_registry_format": ar_format,
                "bucket_name": bucket_name,
                "bucket_exists": bkt_exists,
                "bucket_owned_by_project": bkt_owned_by_project,
                "uniform_bucket_level_access": ubla_enabled,
                "has_delete_lifecycle_rule": has_delete_lifecycle,
                "runner_has_storage_object_user": runner_has_bucket_iam,
            },
        )
    )

    # Check 3.2: Cloud Run v2 Worker Job (`wiz-codemender-slim`) (3 pts)
    url_job = (
        f"https://run.googleapis.com/v2/projects/{urllib.parse.quote(project_id)}"
        f"/locations/{urllib.parse.quote(region)}/jobs/{urllib.parse.quote(job_name)}"
    )
    st_job, data_job, _ = _http_json(url_job, headers=auth_headers)
    job_exists = st_job == 200 and isinstance(data_job, dict)
    job_sa = ""
    job_timeout = ""
    job_image = ""
    job_cpu = ""
    job_mem = ""
    job_env: Dict[str, str] = {}

    if job_exists:
        task_tmpl = ((data_job.get("template") or {}).get("template") or {})
        job_sa = str(task_tmpl.get("serviceAccount") or "")
        job_timeout = str(task_tmpl.get("timeout") or "")
        containers = task_tmpl.get("containers") or []
        if containers and isinstance(containers[0], dict):
            c0 = containers[0]
            job_image = str(c0.get("image") or "")
            limits = ((c0.get("resources") or {}).get("limits") or {})
            job_cpu = str(limits.get("cpu") or "")
            job_mem = str(limits.get("memory") or "")
            for env_item in c0.get("env") or []:
                if isinstance(env_item, dict) and env_item.get("name"):
                    job_env[str(env_item["name"])] = str(env_item.get("value") or "")

    job_sa_ok = job_sa == runner_sa_email
    job_image_ok = bool(job_image and "worker" in job_image)
    job_res_ok = job_cpu == "2" and job_mem == "4Gi" and job_timeout == "1800s"
    job_env_ok = (
        job_env.get("CM_DISABLE_SANDBOX") == "true"
        and bool(job_env.get("WIZ_SECRET_NAME"))
        and job_env.get("PROJECT_ID") == project_id
        and job_env.get("SCAN_ARTIFACTS_BUCKET") == bucket_name
    )
    step3_2_ok = job_exists and job_sa_ok and job_image_ok and job_res_ok and job_env_ok
    checks.append(
        make_check(
            check_id="3.2",
            pillar=p3_name,
            title=f"Cloud Run v2 Worker Job (`{job_name}`) Spec & Runtime Environment",
            passed=step3_2_ok,
            max_points=3,
            earned_points=3 if step3_2_ok else 0,
            summary=(
                f"Cloud Run Job `{job_name}` is deployed in `{region}` with SA `{runner_sa_email}`, image `{job_image}`, 2 vCPU / 4Gi RAM / 1800s timeout, and required environment variables."
                if step3_2_ok
                else (
                    f"Cloud Run Job `{job_name}` check failed (exists={job_exists}, sa_ok={job_sa_ok}, "
                    f"image_ok={job_image_ok}, resources_ok={job_res_ok}, env_ok={job_env_ok}). "
                    "Note: in --collapsed mode, publish `worker:slim` via `deploy-worker.yml` then re-run `./setup.sh` to create the job."
                )
            ),
            evidence={
                "job_name": job_name,
                "region": region,
                "job_exists": job_exists,
                "service_account": job_sa,
                "image": job_image,
                "cpu": job_cpu,
                "memory": job_mem,
                "timeout": job_timeout,
                "env": job_env,
            },
        )
    )

    # -------------------------------------------------------------------------
    # STEP 4: GitHub Actions Workload Identity Federation (WIF) (5 pts)
    # -------------------------------------------------------------------------
    print("[5/5] Checking Goal 1 / Step 4: GitHub Actions Workload Identity Federation (WIF)...")
    p4_name = "Pillar 4: GitHub Actions Workload Identity Federation (WIF)"

    # Check 4.1: WIF Pool (`codemender-pool`) & GitHub OIDC Provider (`github-provider`) (2 pts)
    pool_id = os.environ.get("WIF_POOL_NAME") or "codemender-pool"
    provider_id = os.environ.get("WIF_PROVIDER_NAME") or "github-provider"

    url_pool = (
        f"https://iam.googleapis.com/v1/projects/{urllib.parse.quote(project_id)}"
        f"/locations/global/workloadIdentityPools/{urllib.parse.quote(pool_id)}"
    )
    st_pool, data_pool, _ = _http_json(url_pool, headers=auth_headers)
    pool_active = (
        st_pool == 200
        and isinstance(data_pool, dict)
        and str(data_pool.get("state") or "") == "ACTIVE"
        and not data_pool.get("disabled", False)
    )

    url_prov = f"{url_pool}/providers/{urllib.parse.quote(provider_id)}"
    st_prov, data_prov, _ = _http_json(url_prov, headers=auth_headers)
    prov_active = (
        st_prov == 200
        and isinstance(data_prov, dict)
        and str(data_prov.get("state") or "") == "ACTIVE"
        and not data_prov.get("disabled", False)
    )
    issuer_uri = str(((data_prov or {}).get("oidc") or {}).get("issuerUri") or "") if isinstance(data_prov, dict) else ""
    attr_map = ((data_prov or {}).get("attributeMapping") or {}) if isinstance(data_prov, dict) else {}
    attr_cond = str((data_prov or {}).get("attributeCondition") or "") if isinstance(data_prov, dict) else ""
    mappings_ok = (
        attr_map.get("google.subject") == "assertion.sub"
        and attr_map.get("attribute.repository") == "assertion.repository"
        and attr_map.get("attribute.repository_owner") == "assertion.repository_owner"
    )
    step4_1_ok = (
        pool_active
        and prov_active
        and issuer_uri == "https://token.actions.githubusercontent.com"
        and mappings_ok
    )
    checks.append(
        make_check(
            check_id="4.1",
            pillar=p4_name,
            title=f"WIF Pool (`{pool_id}`) & GitHub OIDC Provider (`{provider_id}`)",
            passed=step4_1_ok,
            max_points=2,
            earned_points=2 if step4_1_ok else 0,
            summary=(
                f"WIF pool `{pool_id}` and OIDC provider `{provider_id}` (`https://token.actions.githubusercontent.com`) are ACTIVE with required GitHub attribute mappings."
                if step4_1_ok
                else (
                    f"WIF pool/provider check incomplete (pool_active={pool_active}, provider_active={prov_active}, "
                    f"issuer_uri={issuer_uri}, mappings_ok={mappings_ok})."
                )
            ),
            evidence={
                "pool_id": pool_id,
                "pool_active": pool_active,
                "provider_id": provider_id,
                "provider_active": prov_active,
                "issuer_uri": issuer_uri,
                "attribute_mapping": attr_map,
                "attribute_condition": attr_cond,
            },
        )
    )

    # Check 4.2: Separate Builder & Runner WIF Service Account Impersonation Bindings (3 pts)
    pool_prefix = f"principalSet://iam.googleapis.com/projects/{project_number}/locations/global/workloadIdentityPools/{pool_id}/"

    st_bsa_iam, data_bsa_iam, _ = _http_json(
        f"{url_builder_sa}:getIamPolicy",
        method="POST",
        headers=auth_headers,
        body={},
    )
    builder_wif_members: List[str] = []
    if st_bsa_iam == 200 and isinstance(data_bsa_iam, dict):
        for b in data_bsa_iam.get("bindings", []):
            if b.get("role") == "roles/iam.workloadIdentityUser":
                for m in b.get("members") or []:
                    if str(m).startswith(pool_prefix):
                        builder_wif_members.append(str(m))

    st_rsa_iam, data_rsa_iam, _ = _http_json(
        f"{url_runner_sa}:getIamPolicy",
        method="POST",
        headers=auth_headers,
        body={},
    )
    runner_wif_members: List[str] = []
    if st_rsa_iam == 200 and isinstance(data_rsa_iam, dict):
        for b in data_rsa_iam.get("bindings", []):
            if b.get("role") == "roles/iam.workloadIdentityUser":
                for m in b.get("members") or []:
                    if str(m).startswith(pool_prefix):
                        runner_wif_members.append(str(m))

    builder_wif_ok = any("attribute.repository_owner/" in m for m in builder_wif_members)
    runner_wif_ok = any(
        ("attribute.repository/" in m or "attribute.repository_owner/" in m)
        for m in runner_wif_members
    )
    step4_2_ok = builder_wif_ok and runner_wif_ok

    checks.append(
        make_check(
            check_id="4.2",
            pillar=p4_name,
            title="Builder & Runner Service Account WIF Impersonation Bindings (`roles/iam.workloadIdentityUser`)",
            passed=step4_2_ok,
            max_points=3,
            earned_points=3 if step4_2_ok else 0,
            summary=(
                "Both `codemender-slim-builder` and `codemender-slim-runner` grant `roles/iam.workloadIdentityUser` to the shared WIF pool."
                if step4_2_ok
                else (
                    f"WIF SA binding check incomplete (builder_wif_bound={builder_wif_ok}, "
                    f"runner_wif_bound={runner_wif_ok})."
                )
            ),
            evidence={
                "expected_pool_prefix": pool_prefix,
                "builder_sa_wif_members": builder_wif_members,
                "builder_wif_ok": builder_wif_ok,
                "runner_sa_wif_members": runner_wif_members,
                "runner_wif_ok": runner_wif_ok,
            },
        )
    )

    return checks


# ============================================================================
# GOAL 2: VERIFYING WIZ RESOURCES ARE CREATED
# ============================================================================
def _load_wiz_secret_from_gcp(
    project_id: str,
    auth_headers: Dict[str, str],
    secret_name: str = "wiz-mcp-config",
) -> Dict[str, Any]:
    """Reads and parses the Wiz MCP JSON secret from GCP Secret Manager without exposing secrets."""
    url_ver = (
        f"https://secretmanager.googleapis.com/v1/projects/{urllib.parse.quote(project_id)}"
        f"/secrets/{urllib.parse.quote(secret_name)}/versions/latest:access"
    )
    st, data, raw = _http_json(url_ver, headers=auth_headers)
    if st != 200 or not isinstance(data, dict):
        return {
            "ok": False,
            "http_status": st,
            "error": f"Could not access Secret Manager secret '{secret_name}' (HTTP {st}): {raw[:200]}",
        }
    b64_data = str((data.get("payload") or {}).get("data") or "")
    if not b64_data:
        return {"ok": False, "http_status": st, "error": f"Secret '{secret_name}' payload is empty."}
    try:
        sec_obj = json.loads(base64.b64decode(b64_data).decode("utf-8"))
        if not isinstance(sec_obj, dict):
            return {"ok": False, "http_status": st, "error": f"Secret '{secret_name}' is not a JSON object."}
    except Exception as exc:
        return {"ok": False, "http_status": st, "error": f"Secret '{secret_name}' invalid JSON: {exc}"}

    cid = _first_of(sec_obj, "client_id", "Wiz-Client-Id", "Wiz_Client_Id", "clientId")
    csec = _first_of(sec_obj, "client_secret", "Wiz-Client-Secret", "Wiz_Client_Secret", "clientSecret")
    dc = _first_of(sec_obj, "datacenter", "Wiz-DataCenter", "data_center")
    mcp_url = _first_of(sec_obj, "mcp_url", "mcpUrl", "WIZ_MCP_URL", "url") or "https://mcp.app.wiz.io?mode=explicit"
    if not (cid and csec and dc):
        return {
            "ok": False,
            "http_status": st,
            "error": f"Secret '{secret_name}' missing required fields (client_id={bool(cid)}, client_secret={bool(csec)}, datacenter={bool(dc)}).",
        }
    return {
        "ok": True,
        "http_status": st,
        "secret_name": secret_name,
        "client_id": cid,
        "client_secret": csec,
        "datacenter": dc,
        "mcp_url": mcp_url,
    }


def _derive_wiz_endpoints(datacenter: str, mcp_url: str) -> Tuple[str, str, str]:
    """Derives (tenant_env, auth_url, graphql_url) from Wiz datacenter and mcp_url."""
    tenant_env = "app"
    try:
        host = (urllib.parse.urlparse(mcp_url).hostname or "").lower()
        m = re.match(r"^mcp\.([a-z0-9-]+)\.wiz\.io$", host)
        if m:
            tenant_env = m.group(1)
    except Exception:
        tenant_env = "app"
    auth_url = f"https://auth.{tenant_env}.wiz.io/oauth/token"
    gql_url = f"https://api.{datacenter}.{tenant_env}.wiz.io/graphql"
    return tenant_env, auth_url, gql_url


def _mint_wiz_oauth_token(auth_url: str, client_id: str, client_secret: str) -> Dict[str, Any]:
    """Exchanges Wiz client credentials for an OAuth2 Bearer token and decodes non-secret claims."""
    form_body = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "audience": "wiz-api",
            "client_id": client_id,
            "client_secret": client_secret,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url=auth_url,
        data=form_body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20, context=_SSL_CTX) as resp:
            status = resp.status
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            token = str(data.get("access_token") or "")
            if status != 200 or not token:
                return {"ok": False, "http_status": status, "error": "Wiz OAuth returned no access_token."}
            decoded = _decode_jwt_unverified(token)
            return {
                "ok": True,
                "http_status": status,
                "access_token": token,
                "claims": decoded.get("payload") or {},
            }
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace") if err.fp else str(err)
        return {"ok": False, "http_status": err.code, "error": f"Wiz OAuth HTTP {err.code}: {raw[:200]}"}
    except Exception as exc:
        return {"ok": False, "http_status": 0, "error": f"Wiz OAuth request error: {exc}"}


def _wiz_graphql_query(
    gql_url: str,
    wiz_token: str,
    query: str,
    variables: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Executes a read-only GraphQL query against the Wiz API."""
    body: Dict[str, Any] = {"query": query}
    if variables:
        body["variables"] = variables
    st, data, raw = _http_json(
        url=gql_url,
        method="POST",
        headers={
            "Authorization": f"Bearer {wiz_token}",
            "Content-Type": "application/json",
        },
        body=body,
        timeout=25,
    )
    if st != 200 or not isinstance(data, dict):
        return {"http_status": st, "data": None, "errors": [{"message": f"HTTP {st}: {raw[:250]}"}]}
    return {
        "http_status": st,
        "data": data.get("data"),
        "errors": data.get("errors") or [],
    }


def _resolve_student_ldap_candidates(
    student_info: Dict[str, Any],
    wiz_jwt_claims: Dict[str, Any],
    explicit_ldap: str = "",
) -> List[str]:
    """
    Dynamically derives the student's LDAP prefix(es) from CLI override, Wiz OAuth JWT email,
    and authenticated GCP identity (zero hardcoded student identifiers).
    """
    candidates: List[str] = []

    def _add(raw_val: str) -> None:
        v = str(raw_val or "").strip()
        if not v or v.lower() == "unknown" or v.lower().startswith("sub:"):
            return
        if "@" in v:
            v = v.split("@", 1)[0].strip()
        v = v.lower()
        if v and v not in candidates:
            candidates.append(v)

    if explicit_ldap:
        _add(explicit_ldap)
    if os.environ.get("STUDENT_LDAP"):
        _add(os.environ["STUDENT_LDAP"])

    # Wiz JWT email claim reflects the exact Wiz user who created the MCP integration
    _add(str(wiz_jwt_claims.get("email") or ""))
    _add(str(student_info.get("authenticated_principal_email") or ""))
    _add(str(student_info.get("student_id") or ""))
    _add(str(student_info.get("gcloud_config_account") or ""))
    return candidates


def _matches_ldap_prefix(name: str, ldap_candidates: List[str]) -> bool:
    """Case-insensitive prefix check: True if `name` starts with any student LDAP prefix."""
    cleaned = str(name or "").strip().lower()
    if not cleaned or not ldap_candidates:
        return False
    return any(cleaned.startswith(ldap.lower()) for ldap in ldap_candidates)


def _strip_integration_uuid_suffix(sa_name: str, integration_id: str = "") -> str:
    """Extracts the human-readable Wiz deployment/integration name from '<name>_<uuid>'."""
    val = str(sa_name or "").strip()
    if integration_id and val.endswith(f"_{integration_id}"):
        return val[: -(len(integration_id) + 1)]
    m = re.match(r"^(.*?)_[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", val)
    return m.group(1) if m else val


def run_goal_2_wiz_resources_checks(
    project_id: str,
    auth_headers: Dict[str, str],
    repo_root: Path,
    student_info: Dict[str, Any],
    explicit_ldap: str = "",
) -> List[Dict[str, Any]]:
    """Verifies Goal 2 (Option A, 4x10=40 pts): Wiz MCP Deployment & Live Repo Context, Custom Posture Policy, Automation Workflow, and Posture Issue."""
    checks: List[Dict[str, Any]] = []
    secret_name = os.environ.get("WIZ_SECRET_NAME") or "wiz-mcp-config"

    # Extract Wiz credentials from Secret Manager and obtain a Wiz OAuth token
    sec_res = _load_wiz_secret_from_gcp(project_id, auth_headers, secret_name=secret_name)
    wiz_token = ""
    wiz_claims: Dict[str, Any] = {}
    datacenter = str(sec_res.get("datacenter") or "")
    mcp_url = str(sec_res.get("mcp_url") or "")
    tenant_env, auth_url, gql_url = _derive_wiz_endpoints(datacenter, mcp_url) if sec_res.get("ok") else ("app", "", "")
    oauth_error = str(sec_res.get("error") or "")

    if sec_res.get("ok"):
        tok_res = _mint_wiz_oauth_token(
            auth_url=auth_url,
            client_id=str(sec_res["client_id"]),
            client_secret=str(sec_res["client_secret"]),
        )
        if tok_res.get("ok"):
            wiz_token = str(tok_res["access_token"])
            wiz_claims = tok_res.get("claims") or {}
        else:
            oauth_error = str(tok_res.get("error") or "Failed to obtain Wiz OAuth token.")

    ldap_candidates = _resolve_student_ldap_candidates(
        student_info=student_info,
        wiz_jwt_claims=wiz_claims,
        explicit_ldap=explicit_ldap,
    )
    primary_ldap = ldap_candidates[0] if ldap_candidates else ""

    # -------------------------------------------------------------------------
    # STEP 1: Wiz MCP Integration Deployment & Live GitHub Repo Context (10 pts)
    # -------------------------------------------------------------------------
    print("[2/5] Checking Goal 2 / Step 1: Wiz MCP Integration Deployment & Live GitHub Repo Context...")
    p1_name = "Pillar 1: Wiz MCP Integration Deployment & Live GitHub Repo Context"

    integration_obj: Dict[str, Any] = {}
    raw_integ_claim = wiz_claims.get("integration")
    if isinstance(raw_integ_claim, str) and raw_integ_claim.strip().startswith("{"):
        try:
            integration_obj = json.loads(raw_integ_claim)
        except Exception:
            integration_obj = {}
    elif isinstance(raw_integ_claim, dict):
        integration_obj = raw_integ_claim

    integ_id = str(integration_obj.get("id") or "")
    integ_type = str(integration_obj.get("type") or "")
    raw_sa_name = str(wiz_claims.get("name") or "")
    deployment_name = _strip_integration_uuid_suffix(raw_sa_name, integ_id)

    viewer_scopes: List[str] = []
    viewer_tenant: Dict[str, Any] = {}
    matched_deployments: List[Dict[str, Any]] = []

    if wiz_token:
        v_resp = _wiz_graphql_query(
            gql_url,
            wiz_token,
            """
            query {
              viewerV2 {
                principal {
                  __typename
                  ... on ServiceAccount {
                    id
                    name
                    type
                    scopes
                  }
                }
                tenant { id name shortName dataCenter }
              }
            }
            """,
        )
        v_data = (v_resp.get("data") or {}).get("viewerV2") or {}
        principal = v_data.get("principal") or {}
        viewer_scopes = sorted(str(s) for s in (principal.get("scopes") or []))
        viewer_tenant = v_data.get("tenant") or {}
        if not raw_sa_name and principal.get("name"):
            raw_sa_name = str(principal["name"])
            deployment_name = _strip_integration_uuid_suffix(raw_sa_name, integ_id)

        # If read:deployments / read:integrations is granted, also search deployments/integrations directly
        if {"read:all", "read:deployments"} & set(viewer_scopes):
            for ldap in ldap_candidates:
                d_resp = _wiz_graphql_query(
                    gql_url,
                    wiz_token,
                    'query($s: String) { deployments(first: 25, filterBy: { search: $s }) { nodes { id name type subtype status } } }',
                    {"s": ldap},
                )
                for node in ((d_resp.get("data") or {}).get("deployments") or {}).get("nodes") or []:
                    if isinstance(node, dict) and _matches_ldap_prefix(str(node.get("name") or ""), ldap_candidates):
                        n_type = f"{node.get('type', '')} {node.get('subtype', '')}".upper()
                        if "MCP" in n_type or "INTEGRATION" in n_type or "mcp" in str(node.get("name") or "").lower():
                            matched_deployments.append(
                                {
                                    "id": node.get("id"),
                                    "name": node.get("name"),
                                    "type": node.get("type"),
                                    "subtype": node.get("subtype"),
                                    "status": node.get("status"),
                                }
                            )
        if {"read:all", "read:integrations"} & set(viewer_scopes):
            for ldap in ldap_candidates:
                i_resp = _wiz_graphql_query(
                    gql_url,
                    wiz_token,
                    'query($s: String) { integrations(first: 25, filterBy: { search: $s }) { nodes { id name type status } } }',
                    {"s": ldap},
                )
                for node in ((i_resp.get("data") or {}).get("integrations") or {}).get("nodes") or []:
                    if isinstance(node, dict) and _matches_ldap_prefix(str(node.get("name") or ""), ldap_candidates):
                        if str(node.get("type") or "").upper() == "WIZ_MCP" or "mcp" in str(node.get("name") or "").lower():
                            matched_deployments.append(
                                {
                                    "id": node.get("id"),
                                    "name": node.get("name"),
                                    "type": node.get("type"),
                                    "status": node.get("status"),
                                }
                            )

    jwt_mcp_deployment_ok = (
        bool(wiz_token)
        and integ_type.upper() == "WIZ_MCP"
        and _matches_ldap_prefix(deployment_name, ldap_candidates)
    )
    step1_ok = jwt_mcp_deployment_ok or bool(matched_deployments)
    verified_mcp_name = (
        deployment_name
        if jwt_mcp_deployment_ok
        else (str(matched_deployments[0].get("name") or "") if matched_deployments else deployment_name)
    )

    viewer_scope_set = set(viewer_scopes)
    required_wiz_scopes = [
        "read:posture_issue_policies",
        "read:posture_issues",
        "read:automation_workflows",
    ]
    missing_recommended_scopes = (
        []
        if "read:all" in viewer_scope_set
        else [s for s in required_wiz_scopes if s not in viewer_scope_set]
    )

    # Check 1.1: MCP Wiz Integration Deployment Beginning with Student LDAP (5 pts)
    checks.append(
        make_check(
            check_id="1.1",
            pillar=p1_name,
            title="MCP Wiz Integration Deployment Beginning with Student LDAP",
            passed=step1_ok,
            max_points=5,
            earned_points=5 if step1_ok else 0,
            summary=(
                f"Verified Wiz MCP Integration deployment `{verified_mcp_name}` (`type: {integ_type or 'WIZ_MCP'}`) starting with student LDAP `{primary_ldap}` using credentials from Secret Manager `{secret_name}`."
                if step1_ok
                else (
                    f"Wiz MCP Integration deployment verification failed: {oauth_error}"
                    if oauth_error
                    else (
                        f"Expected an active Wiz MCP Integration (`WIZ_MCP`) starting with LDAP {ldap_candidates}, "
                        f"but found deployment `{deployment_name or 'none'}` (type=`{integ_type or 'unknown'}`)."
                    )
                )
            ),
            evidence={
                "secret_name": secret_name,
                "datacenter": datacenter,
                "tenant_env": tenant_env,
                "wiz_tenant": viewer_tenant,
                "ldap_candidates": ldap_candidates,
                "jwt_integration_type": integ_type,
                "jwt_integration_id": integ_id,
                "deployment_name": deployment_name,
                "jwt_mcp_deployment_ok": jwt_mcp_deployment_ok,
                "graphql_matched_deployments": matched_deployments[:5],
                "service_account_scopes": viewer_scopes,
                "missing_recommended_scopes": missing_recommended_scopes,
                "error": oauth_error,
            },
        )
    )

    # Check 1.2: Live Wiz MCP Authentication & Target GitHub Repo Onboarded (5 pts)
    cand_repos, cand_owners = _discover_student_github_targets(
        project_id=project_id,
        auth_headers=auth_headers,
        repo_root=repo_root,
    )
    if sec_res.get("ok"):
        mcp_res = _verify_wiz_mcp_and_target_repo_context(
            mcp_url=mcp_url,
            client_id=str(sec_res["client_id"]),
            client_secret=str(sec_res["client_secret"]),
            datacenter=datacenter,
            candidate_repos=cand_repos,
            candidate_owners=cand_owners,
        )
    else:
        mcp_res = {
            "connected": False,
            "sample_info_retrieved": False,
            "candidate_repos": cand_repos,
            "candidate_owners": cand_owners,
            "error": oauth_error or f"Secret `{secret_name}` unavailable.",
        }
    mcp_ok = bool(mcp_res.get("connected") and mcp_res.get("sample_info_retrieved"))
    checks.append(
        make_check(
            check_id="1.2",
            pillar=p1_name,
            title="Live Wiz MCP Auth & Target GitHub Repo Context Retrieval",
            passed=mcp_ok,
            max_points=5,
            earned_points=5 if mcp_ok else 0,
            summary=(
                f"Authenticated to Wiz MCP (`{mcp_url}`, datacenter `{datacenter}`) using `{secret_name}` and retrieved "
                f"{mcp_res.get('matched_resource_count', 0)} GitHub repository/branch resource(s) and sample security findings "
                f"for query `{mcp_res.get('discovered_search_query', '')}`."
                if mcp_ok
                else f"Wiz MCP target repo context retrieval failed: {mcp_res.get('error')}"
            ),
            evidence={
                "mcp_url": mcp_url,
                "datacenter": datacenter,
                **mcp_res,
            },
        )
    )

    # -------------------------------------------------------------------------
    # STEP 2: Wiz Custom Posture Policy (<ldap>*) (10 pts)
    # -------------------------------------------------------------------------
    print("[3/5] Checking Goal 2 / Step 2: Wiz Custom Posture Policy (<ldap>*)...")
    p2_name = "Pillar 2: Wiz Custom Posture Policy"

    matched_policies_map: Dict[str, Dict[str, Any]] = {}
    policies_errors: List[str] = []
    missing_policy_scope = False

    if wiz_token:
        for ldap in ldap_candidates:
            pol_resp = _wiz_graphql_query(
                gql_url,
                wiz_token,
                """
                query($search: String) {
                  postureIssuePolicies(first: 50, filterBy: { search: $search }) {
                    totalCount
                    nodes {
                      id
                      name
                      enabled
                      severity
                      type
                      creatorType
                      createdAt
                      lastSuccessfulRunAt
                      projects { id name }
                      createdBy { name email }
                      issueAnalytics { issueCount }
                    }
                  }
                }
                """,
                {"search": ldap},
            )
            for err in pol_resp.get("errors") or []:
                msg = str(err.get("message") or "")
                policies_errors.append(msg[:220])
                if "read:posture_issue_policies" in msg or (err.get("extensions") or {}).get("code") == "UNAUTHORIZED":
                    missing_policy_scope = True

            for pol in ((pol_resp.get("data") or {}).get("postureIssuePolicies") or {}).get("nodes") or []:
                if not isinstance(pol, dict):
                    continue
                pname = str(pol.get("name") or "").strip()
                pid = str(pol.get("id") or pname)
                creator_type = str(pol.get("creatorType") or "").upper()
                if _matches_ldap_prefix(pname, ldap_candidates) and (not creator_type or creator_type == "USER"):
                    projs = [
                        str(pr.get("name") or "")
                        for pr in (pol.get("projects") or [])
                        if isinstance(pr, dict) and pr.get("name")
                    ]
                    matched_policies_map[pid] = {
                        "id": pol.get("id"),
                        "name": pname,
                        "enabled": pol.get("enabled"),
                        "severity": pol.get("severity"),
                        "type": pol.get("type"),
                        "creator_type": pol.get("creatorType"),
                        "created_at": pol.get("createdAt"),
                        "last_successful_run_at": pol.get("lastSuccessfulRunAt"),
                        "projects": projs if projs else ["All Projects"],
                        "created_by": (pol.get("createdBy") or {}).get("email") or (pol.get("createdBy") or {}).get("name") or "",
                        "issue_count": int(((pol.get("issueAnalytics") or {}).get("issueCount")) or 0),
                        "source": "postureIssuePolicies",
                    }

    matched_policies = list(matched_policies_map.values())
    step2_ok = len(matched_policies) > 0
    if step2_ok:
        step2_summary = (
            f"Found {len(matched_policies)} custom Wiz Posture Policy/Policies starting with `{primary_ldap}` "
            f"(e.g., `{matched_policies[0]['name']}`, type=`{matched_policies[0]['type']}`, "
            f"severity=`{matched_policies[0]['severity']}`, enabled=`{matched_policies[0]['enabled']}`)."
        )
    elif oauth_error:
        step2_summary = f"Wiz authentication failed: {oauth_error}"
    elif missing_policy_scope:
        step2_summary = (
            "Access denied querying `postureIssuePolicies`. Grant the `read:posture_issue_policies` permission scope "
            f"on your Wiz MCP integration (`{deployment_name or secret_name}`) and re-run verification."
        )
    else:
        step2_summary = (
            f"No custom Wiz Posture Policy beginning with {ldap_candidates} was found. "
            "Create a custom Posture Policy beginning with your LDAP."
        )

    checks.append(
        make_check(
            check_id="2.1",
            pillar=p2_name,
            title="Custom Wiz Posture Policy Beginning with Student LDAP",
            passed=step2_ok,
            max_points=10,
            earned_points=10 if step2_ok else 0,
            summary=step2_summary,
            evidence={
                "ldap_candidates": ldap_candidates,
                "has_read_posture_issue_policies_scope": bool({"read:all", "read:posture_issue_policies"} & viewer_scope_set),
                "missing_policy_scope": missing_policy_scope,
                "matched_policy_count": len(matched_policies),
                "matched_policies": matched_policies[:10],
                "graphql_errors": policies_errors[:3],
            },
        )
    )

    # -------------------------------------------------------------------------
    # STEP 3: Wiz Automation Workflow (<ldap>*) (10 pts)
    # -------------------------------------------------------------------------
    print("[4/5] Checking Goal 2 / Step 3: Wiz Automation Workflow (<ldap>*)...")
    p3_name = "Pillar 3: Wiz Automation Workflow"

    matched_workflows: List[Dict[str, Any]] = []
    workflow_errors: List[str] = []
    missing_wf_scope = False
    has_posture_issues_scope = bool({"read:all", "read:posture_issues"} & viewer_scope_set)

    if wiz_token:
        seen_wf_ids: Set[str] = set()

        def _collect_workflows(nodes: List[Any], source_name: str = "automationWorkflows") -> None:
            for wf in nodes:
                if not isinstance(wf, dict):
                    continue
                wname = str(wf.get("name") or "")
                wid = str(wf.get("id") or "")
                if _matches_ldap_prefix(wname, ldap_candidates) and wid not in seen_wf_ids:
                    seen_wf_ids.add(wid)
                    matched_workflows.append(
                        {
                            "id": wid,
                            "name": wname,
                            "enabled": wf.get("enabled"),
                            "type": wf.get("type") or wf.get("triggerSource"),
                            "project": (wf.get("project") or {}).get("name") if isinstance(wf.get("project"), dict) else "All Projects",
                            "created_by": (wf.get("createdBy") or {}).get("email") or (wf.get("createdBy") or {}).get("name") or "",
                            "source": source_name,
                        }
                    )

        # Search by LDAP first (scales cleanly to large cohorts with 100+ workflows)
        for ldap in ldap_candidates:
            wf_resp = _wiz_graphql_query(
                gql_url,
                wiz_token,
                """
                query($search: String) {
                  automationWorkflows(first: 100, filterBy: { search: $search }) {
                    totalCount
                    nodes {
                      id
                      name
                      enabled
                      type
                      project { id name }
                      createdBy { name email }
                    }
                  }
                }
                """,
                {"search": ldap},
            )
            for err in wf_resp.get("errors") or []:
                msg = str(err.get("message") or "")
                workflow_errors.append(msg[:220])
                if "read:automation_workflows" in msg or (err.get("extensions") or {}).get("code") == "UNAUTHORIZED":
                    missing_wf_scope = True
            _collect_workflows(((wf_resp.get("data") or {}).get("automationWorkflows") or {}).get("nodes") or [])

        # Paginated unfiltered fallback if search yielded nothing and access was allowed
        if not matched_workflows and not missing_wf_scope:
            cursor: Optional[str] = None
            for _ in range(5):
                wf_resp = _wiz_graphql_query(
                    gql_url,
                    wiz_token,
                    """
                    query($after: String) {
                      automationWorkflows(first: 100, after: $after) {
                        totalCount
                        pageInfo { hasNextPage endCursor }
                        nodes {
                          id
                          name
                          enabled
                          type
                          project { id name }
                          createdBy { name email }
                        }
                      }
                    }
                    """,
                    {"after": cursor} if cursor else None,
                )
                for err in wf_resp.get("errors") or []:
                    msg = str(err.get("message") or "")
                    workflow_errors.append(msg[:220])
                    if "read:automation_workflows" in msg or (err.get("extensions") or {}).get("code") == "UNAUTHORIZED":
                        missing_wf_scope = True
                conn = (wf_resp.get("data") or {}).get("automationWorkflows") or {}
                _collect_workflows(conn.get("nodes") or [])
                pi = conn.get("pageInfo") or {}
                if matched_workflows or not pi.get("hasNextPage") or not pi.get("endCursor"):
                    break
                cursor = str(pi["endCursor"])

        # Fallback: also inspect automationRules if no workflow matched and scope is available
        if not matched_workflows and ({"read:all", "read:automation_rules"} & viewer_scope_set):
            ar_resp = _wiz_graphql_query(
                gql_url,
                wiz_token,
                """
                query {
                  automationRules(first: 100) {
                    totalCount
                    nodes {
                      id
                      name
                      enabled
                      triggerSource
                      project { id name }
                    }
                  }
                }
                """,
            )
            _collect_workflows(((ar_resp.get("data") or {}).get("automationRules") or {}).get("nodes") or [], "automationRules")

    step3_ok = len(matched_workflows) > 0
    if step3_ok:
        step3_summary = (
            f"Found {len(matched_workflows)} Wiz Automation Workflow(s) starting with `{primary_ldap}` "
            f"(e.g., `{matched_workflows[0]['name']}`)."
        )
    elif oauth_error:
        step3_summary = f"Wiz authentication failed: {oauth_error}"
    elif missing_wf_scope:
        step3_summary = (
            "Access denied querying `automationWorkflows`. Grant the `read:automation_workflows` permission scope "
            f"on your Wiz MCP integration (`{deployment_name or secret_name}`) and re-run verification."
        )
    elif not has_posture_issues_scope:
        step3_summary = (
            f"No Wiz Automation Workflow beginning with {ldap_candidates} was found. "
            "NOTE: Your Wiz MCP integration is missing the `read:posture_issues` scope — Wiz hides "
            "Posture-Issue-triggered workflows from `automationWorkflows` until `read:posture_issues` is granted."
        )
    else:
        step3_summary = (
            f"No Wiz Automation Workflow beginning with {ldap_candidates} was found under All Projects. "
            "Ensure your workflow name begins with your LDAP and is scoped to All Projects."
        )

    checks.append(
        make_check(
            check_id="3.1",
            pillar=p3_name,
            title="Wiz Automation Workflow Beginning with Student LDAP",
            passed=step3_ok,
            max_points=10,
            earned_points=10 if step3_ok else 0,
            summary=step3_summary,
            evidence={
                "ldap_candidates": ldap_candidates,
                "has_read_automation_workflows_scope": bool({"read:all", "read:automation_workflows"} & viewer_scope_set),
                "has_read_posture_issues_scope": has_posture_issues_scope,
                "missing_workflow_scope": missing_wf_scope,
                "matched_workflow_count": len(matched_workflows),
                "matched_workflows": matched_workflows[:10],
                "graphql_errors": workflow_errors[:3],
            },
        )
    )

    # -------------------------------------------------------------------------
    # STEP 4: Posture Issue for Student's Posture Policy (<ldap>*) (10 pts)
    # -------------------------------------------------------------------------
    print("[5/5] Checking Goal 2 / Step 4: Posture Issue for Student's Posture Policy (<ldap>*)...")
    p4_name = "Pillar 4: Posture Issue for Student's Posture Policy"

    matched_posture_issues: List[Dict[str, Any]] = []
    posture_issues_errors: List[str] = []
    missing_posture_issues_scope = False
    posture_issue_source = ""
    policy_ids = [str(p["id"]) for p in matched_policies if p.get("id")]

    if wiz_token and has_posture_issues_scope:
        seen_pi_ids: Set[str] = set()
        if policy_ids:
            pi_resp = _wiz_graphql_query(
                gql_url,
                wiz_token,
                """
                query($pids: [ID!]!) {
                  postureIssues(first: 50, filterBy: { policy: { equals: $pids } }) {
                    totalCount
                    nodes {
                      id
                      name
                      type
                      status
                      severity
                      createdAt
                      resolvedAt
                      policy { id name enabled severity type creatorType }
                      projects { id name }
                      groupEntity {
                        __typename
                        ... on PostureIssueGroupGraphEntity {
                          snapshot { id name type nativeType cloudPlatform }
                        }
                        ... on PostureIssueGroupProjectEntity {
                          project { id name }
                        }
                      }
                    }
                  }
                }
                """,
                {"pids": policy_ids},
            )
            for err in pi_resp.get("errors") or []:
                msg = str(err.get("message") or "")
                posture_issues_errors.append(msg[:220])
                if "read:posture_issues" in msg or (err.get("extensions") or {}).get("code") == "UNAUTHORIZED":
                    missing_posture_issues_scope = True
            for pi in ((pi_resp.get("data") or {}).get("postureIssues") or {}).get("nodes") or []:
                if not isinstance(pi, dict):
                    continue
                iid = str(pi.get("id") or "")
                if iid and iid in seen_pi_ids:
                    continue
                if iid:
                    seen_pi_ids.add(iid)
                pol = pi.get("policy") or {}
                ge = pi.get("groupEntity") or {}
                snap = ge.get("snapshot") if isinstance(ge.get("snapshot"), dict) else {}
                gproj = ge.get("project") if isinstance(ge.get("project"), dict) else {}
                matched_posture_issues.append(
                    {
                        "issue_id": iid,
                        "name": str(pi.get("name") or ""),
                        "type": pi.get("type"),
                        "status": pi.get("status"),
                        "severity": pi.get("severity"),
                        "created_at": pi.get("createdAt"),
                        "resolved_at": pi.get("resolvedAt"),
                        "entity_name": snap.get("name") or gproj.get("name") or "",
                        "entity_type": snap.get("type") or ge.get("__typename") or "",
                        "cloud_platform": snap.get("cloudPlatform") or "",
                        "policy": {
                            "id": pol.get("id"),
                            "name": str(pol.get("name") or ""),
                            "type": pol.get("type"),
                            "creator_type": pol.get("creatorType"),
                        },
                    }
                )
            if matched_posture_issues:
                posture_issue_source = "postureIssues_api"

        # Secondary search by LDAP on postureIssues in case policy scope differed
        if not matched_posture_issues and not missing_posture_issues_scope:
            for ldap in ldap_candidates:
                pi_resp = _wiz_graphql_query(
                    gql_url,
                    wiz_token,
                    """
                    query($search: String) {
                      postureIssues(first: 50, filterBy: { search: $search }) {
                        totalCount
                        nodes {
                          id
                          name
                          type
                          status
                          severity
                          createdAt
                          resolvedAt
                          policy { id name enabled severity type creatorType }
                          groupEntity {
                            __typename
                            ... on PostureIssueGroupGraphEntity {
                              snapshot { id name type nativeType cloudPlatform }
                            }
                          }
                        }
                      }
                    }
                    """,
                    {"search": ldap},
                )
                for pi in ((pi_resp.get("data") or {}).get("postureIssues") or {}).get("nodes") or []:
                    if not isinstance(pi, dict):
                        continue
                    pol = pi.get("policy") or {}
                    pol_name = str(pol.get("name") or "")
                    if not _matches_ldap_prefix(pol_name, ldap_candidates):
                        continue
                    iid = str(pi.get("id") or "")
                    if iid and iid in seen_pi_ids:
                        continue
                    if iid:
                        seen_pi_ids.add(iid)
                    snap = ((pi.get("groupEntity") or {}).get("snapshot") or {})
                    matched_posture_issues.append(
                        {
                            "issue_id": iid,
                            "name": str(pi.get("name") or ""),
                            "type": pi.get("type"),
                            "status": pi.get("status"),
                            "severity": pi.get("severity"),
                            "created_at": pi.get("createdAt"),
                            "resolved_at": pi.get("resolvedAt"),
                            "entity_name": snap.get("name") or "",
                            "entity_type": snap.get("type") or "",
                            "cloud_platform": snap.get("cloudPlatform") or "",
                            "policy": {
                                "id": pol.get("id"),
                                "name": pol_name,
                                "type": pol.get("type"),
                                "creator_type": pol.get("creatorType"),
                            },
                        }
                    )
                if matched_posture_issues:
                    posture_issue_source = "postureIssues_search"
    elif wiz_token and not has_posture_issues_scope:
        missing_posture_issues_scope = True
        # Non-blocking analytics fallback so missing `read:posture_issues` doesn't hide an active policy issueCount
        policies_with_issues = [p for p in matched_policies if int(p.get("issue_count") or 0) > 0]
        for pol in policies_with_issues:
            matched_posture_issues.append(
                {
                    "issue_id": f"analytics:{pol.get('id')}",
                    "name": pol.get("name"),
                    "type": pol.get("type"),
                    "status": "COUNTED_VIA_POLICY_ANALYTICS",
                    "severity": pol.get("severity"),
                    "issue_count": pol.get("issue_count"),
                    "entity_name": "",
                    "entity_type": "",
                    "cloud_platform": "",
                    "policy": {
                        "id": pol.get("id"),
                        "name": pol.get("name"),
                        "type": pol.get("type"),
                        "creator_type": pol.get("creator_type"),
                    },
                }
            )
        if matched_posture_issues:
            posture_issue_source = "policy_issueAnalytics_fallback"

    step4_ok = len(matched_posture_issues) > 0
    if step4_ok:
        first_pi = matched_posture_issues[0]
        if posture_issue_source == "policy_issueAnalytics_fallback":
            step4_summary = (
                f"Posture Policy `{first_pi['policy']['name']}` reports `issueCount={first_pi.get('issue_count', 1)}` "
                "(grant `read:posture_issues` on your Wiz MCP integration for full Posture Issue IDs, statuses, and resource details)."
            )
        else:
            step4_summary = (
                f"Found {len(matched_posture_issues)} Posture Issue(s) generated by Posture Policy `{first_pi['policy']['name']}` "
                f"(issue `{first_pi['issue_id']}`, status `{first_pi['status']}`, severity `{first_pi['severity']}`, resource `{first_pi['entity_name']}`)."
            )
    elif oauth_error:
        step4_summary = f"Wiz authentication failed: {oauth_error}"
    elif missing_posture_issues_scope:
        step4_summary = (
            "Missing `read:posture_issues` permission scope on your Wiz MCP integration "
            f"(`{deployment_name or secret_name}`), and no active policy `issueCount > 0` was found. "
            "Grant `read:posture_issues` and re-run verification."
        )
    else:
        step4_summary = (
            f"No Posture Issue (OPEN, IN_PROGRESS, or RESOLVED) linked to a Posture Policy beginning with {ldap_candidates} was found in Wiz."
        )

    checks.append(
        make_check(
            check_id="4.1",
            pillar=p4_name,
            title="Posture Issue Exists for Student's Wiz Posture Policy (Any Status)",
            passed=step4_ok,
            max_points=10,
            earned_points=10 if step4_ok else 0,
            summary=step4_summary,
            evidence={
                "ldap_candidates": ldap_candidates,
                "has_read_posture_issues_scope": has_posture_issues_scope,
                "missing_posture_issues_scope": missing_posture_issues_scope,
                "discovery_source": posture_issue_source or "none",
                "accepted_statuses": ["OPEN", "IN_PROGRESS", "RESOLVED"],
                "matched_issue_count": len(matched_posture_issues),
                "matched_posture_issues": matched_posture_issues[:10],
                "graphql_errors": posture_issues_errors[:3],
            },
        )
    )

    return checks


# ============================================================================
# GOAL 3: TARGET REPOSITORY REMEDIATION WORKFLOW, ISSUE & PULL REQUEST
# ============================================================================
EXPECTED_WORKFLOW_NAME = "CodeMender Security Suite (Slim)"
EXPECTED_WORKFLOW_PATH = ".github/workflows/codemender.yml"


def _normalize_ws(text: str) -> str:
    """Normalizes internal whitespace and lowercases text for prefix comparisons."""
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()


def _parse_iso_utc(ts: str) -> Optional[datetime.datetime]:
    """Parses a GitHub ISO-8601 UTC timestamp (e.g. '2026-11-18T22:24:39Z')."""
    val = str(ts or "").strip()
    if not val:
        return None
    try:
        if val.endswith("Z"):
            val = val[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except Exception:
        return None


def _normalize_github_repo(raw: str) -> str:
    """
    Normalizes a GitHub repository reference (URL, git SSH, `owner/repo`, or Wiz
    `owner/repo/branch`) into canonical `owner/repo` format.
    """
    val = str(raw or "").strip().strip("/")
    if not val:
        return ""
    # Handle https://github.com/owner/repo(.git)/... or git@github.com:owner/repo.git
    m_url = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", val, re.IGNORECASE)
    if m_url:
        owner = m_url.group(1).strip()
        repo = m_url.group(2).strip()
        if repo.endswith(".git"):
            repo = repo[:-4]
        return f"{owner}/{repo}" if owner and repo else ""

    parts = [p.strip() for p in val.split("/") if p.strip()]
    if len(parts) >= 2:
        owner = parts[0]
        repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
        if re.match(r"^[A-Za-z0-9_.-]+$", owner) and re.match(r"^[A-Za-z0-9_.-]+$", repo):
            return f"{owner}/{repo}"
    return ""


def _matches_control_prefix(title: str, control_names: List[str]) -> str:
    """
    Returns the matching Wiz Posture Policy name if `title` starts with any student
    Posture Policy name (case-insensitive, whitespace-normalized). Prefers longest match.
    """
    norm_title = _normalize_ws(title)
    if not norm_title or not control_names:
        return ""
    ordered = sorted((c for c in control_names if str(c or "").strip()), key=lambda x: len(x.strip()), reverse=True)
    for ctrl in ordered:
        norm_ctrl = _normalize_ws(ctrl)
        if norm_ctrl and norm_title.startswith(norm_ctrl):
            return ctrl
    return ""


def _get_github_token() -> Tuple[str, str]:
    """Resolves a GitHub API token from env or `gh auth token` without logging secrets."""
    for env_k in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(env_k, "").strip()
        if val:
            return val, f"env:{env_k}"

    gh_bin = shutil.which("gh")
    if gh_bin:
        rc, out, _ = _run_cmd([gh_bin, "auth", "token"], timeout=15)
        if rc == 0 and out:
            tok = out.splitlines()[-1].strip()
            if tok:
                return tok, "gh:auth-token"

    return "", "unauthenticated"


def _github_api_json(api_path: str, gh_token: str = "", timeout: int = 30) -> Tuple[int, Any, str]:
    """Performs a read-only GET call against the GitHub REST API."""
    url = f"https://api.github.com{api_path}" if api_path.startswith("/") else api_path
    headers: Dict[str, str] = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "lab2-codemender-assessor/1.0",
    }
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
    return _http_json(url=url, method="GET", headers=headers, timeout=timeout)


def _extract_goal2_report_context(repo_root: Path) -> Tuple[List[str], List[Dict[str, Any]]]:
    """
    Reads optional local `assessment_report_goal-2-wiz-resources.md` as a secondary fallback
    for discovered Wiz Posture Policy names and target repo candidates (never bypasses live GitHub checks).
    """
    rpt = repo_root / "assessment_report_goal-2-wiz-resources.md"
    policies: List[str] = []
    repo_entries: List[Dict[str, Any]] = []
    if not rpt.is_file():
        return policies, repo_entries
    try:
        raw_md = rpt.read_text(encoding="utf-8")
        m = re.search(
            r"<!-- BEGIN_CANONICAL_ASSESSMENT_JSON -->\s*```json\s*(\{.*?\})\s*```\s*<!-- END_CANONICAL_ASSESSMENT_JSON -->",
            raw_md,
            re.DOTALL,
        )
        if not m:
            return policies, repo_entries
        payload = json.loads(m.group(1))
        for chk in payload.get("checks") or []:
            ev = chk.get("evidence") or {}
            for pol in ev.get("matched_policies") or []:
                pname = str(pol.get("name") or "").strip()
                if pname and pname not in policies:
                    policies.append(pname)
            for pi in ev.get("matched_posture_issues") or []:
                repo_norm = _normalize_github_repo(str(pi.get("entity_name") or ""))
                if repo_norm:
                    repo_entries.append(
                        {
                            "repo": repo_norm,
                            "status": str(pi.get("status") or ""),
                            "created_at": str(pi.get("created_at") or ""),
                            "entity_type": str(pi.get("entity_type") or ""),
                            "source": "goal2_report_fallback",
                        }
                    )
                pol_obj = pi.get("policy") or {}
                pol_name = str(pol_obj.get("name") or "").strip()
                if pol_name and pol_name not in policies:
                    policies.append(pol_name)

        # Legacy report fallback if an older Goal 2 report format is present
        if not policies and not repo_entries:
            for chk in payload.get("checks") or []:
                ev = chk.get("evidence") or {}
                for ctrl in ev.get("matched_controls") or []:
                    cname = str(ctrl.get("name") or "").strip()
                    if cname and cname not in policies:
                        policies.append(cname)
                for iss in ev.get("matched_issues") or []:
                    repo_norm = _normalize_github_repo(str(iss.get("entity_name") or ""))
                    if repo_norm:
                        repo_entries.append(
                            {
                                "repo": repo_norm,
                                "status": str(iss.get("status") or ""),
                                "created_at": str(iss.get("created_at") or ""),
                                "entity_type": str(iss.get("entity_type") or ""),
                                "source": "goal2_report_legacy_fallback",
                            }
                        )
                    for sr in iss.get("matching_source_rules") or []:
                        rname = str(sr.get("name") or "").strip()
                        if rname and rname not in policies:
                            policies.append(rname)
    except Exception:
        pass
    return policies, repo_entries


def _fetch_wiz_controls_and_target_repos(
    project_id: str,
    auth_headers: Dict[str, str],
    student_info: Dict[str, Any],
    repo_root: Path,
    explicit_ldap: str = "",
) -> Dict[str, Any]:
    """
    Queries live Wiz API (same credentials & LDAP resolution as Goal 2) to discover:
      1. The student's custom Wiz Posture Policy names (`<ldap>*`)
      2. Priority-sorted GitHub target repositories from the student's Goal 2 Wiz Posture Issues
    """
    secret_name = os.environ.get("WIZ_SECRET_NAME") or "wiz-mcp-config"
    sec_res = _load_wiz_secret_from_gcp(project_id, auth_headers, secret_name=secret_name)
    wiz_token = ""
    wiz_claims: Dict[str, Any] = {}
    datacenter = str(sec_res.get("datacenter") or "")
    mcp_url = str(sec_res.get("mcp_url") or "")
    _, auth_url, gql_url = _derive_wiz_endpoints(datacenter, mcp_url) if sec_res.get("ok") else ("app", "", "")
    wiz_error = str(sec_res.get("error") or "")

    if sec_res.get("ok"):
        tok_res = _mint_wiz_oauth_token(
            auth_url=auth_url,
            client_id=str(sec_res["client_id"]),
            client_secret=str(sec_res["client_secret"]),
        )
        if tok_res.get("ok"):
            wiz_token = str(tok_res["access_token"])
            wiz_claims = tok_res.get("claims") or {}
        else:
            wiz_error = str(tok_res.get("error") or "Failed to obtain Wiz OAuth token.")

    ldap_candidates = _resolve_student_ldap_candidates(
        student_info=student_info,
        wiz_jwt_claims=wiz_claims,
        explicit_ldap=explicit_ldap,
    )

    policy_names: List[str] = []
    policy_ids: List[str] = []
    repo_records: List[Dict[str, Any]] = []
    viewer_scopes: Set[str] = set()

    if wiz_token:
        v_resp = _wiz_graphql_query(
            gql_url,
            wiz_token,
            """
            query {
              viewerV2 {
                principal {
                  ... on ServiceAccount { scopes }
                }
              }
            }
            """,
        )
        v_scopes = (((v_resp.get("data") or {}).get("viewerV2") or {}).get("principal") or {}).get("scopes") or []
        viewer_scopes = {str(s) for s in v_scopes}

        # 1. Query custom Wiz Posture Policies directly if permitted
        if {"read:all", "read:posture_issue_policies"} & viewer_scopes:
            for ldap in ldap_candidates:
                pol_resp = _wiz_graphql_query(
                    gql_url,
                    wiz_token,
                    """
                    query($search: String) {
                      postureIssuePolicies(first: 50, filterBy: { search: $search }) {
                        nodes { id name type enabled creatorType }
                      }
                    }
                    """,
                    {"search": ldap},
                )
                for p in ((pol_resp.get("data") or {}).get("postureIssuePolicies") or {}).get("nodes") or []:
                    if not isinstance(p, dict):
                        continue
                    pname = str(p.get("name") or "").strip()
                    pid = str(p.get("id") or "").strip()
                    creator_type = str(p.get("creatorType") or "").upper()
                    if _matches_ldap_prefix(pname, ldap_candidates) and (not creator_type or creator_type == "USER"):
                        if pname not in policy_names:
                            policy_names.append(pname)
                        if pid and pid not in policy_ids:
                            policy_ids.append(pid)

        # 2. Query postureIssues for student's Posture Policies and target GitHub repositories
        seen_issue_ids: Set[str] = set()

        def _collect_posture_issue_nodes(nodes: List[Any], require_prefix: bool = False) -> None:
            for pi in nodes:
                if not isinstance(pi, dict):
                    continue
                iid = str(pi.get("id") or "")
                if iid and iid in seen_issue_ids:
                    continue
                pol = pi.get("policy") or {}
                pol_name = str(pol.get("name") or pi.get("name") or "").strip()
                if require_prefix and not _matches_ldap_prefix(pol_name, ldap_candidates):
                    continue
                if iid:
                    seen_issue_ids.add(iid)
                if pol_name and _matches_ldap_prefix(pol_name, ldap_candidates) and pol_name not in policy_names:
                    policy_names.append(pol_name)

                ge = pi.get("groupEntity") or {}
                snap = ge.get("snapshot") if isinstance(ge.get("snapshot"), dict) else {}
                cloud_plat = str(snap.get("cloudPlatform") or "").lower()
                ent_type = str(snap.get("type") or "").upper()
                ent_name = str(snap.get("name") or "")
                if (
                    "github" in cloud_plat
                    or "REPOSITORY" in ent_type
                    or ("/" in ent_name and not ent_name.startswith("/"))
                ):
                    repo_norm = _normalize_github_repo(ent_name)
                    if repo_norm:
                        repo_records.append(
                            {
                                "repo": repo_norm,
                                "status": str(pi.get("status") or ""),
                                "created_at": str(pi.get("createdAt") or ""),
                                "entity_type": ent_type,
                                "policy_names": [pol_name] if pol_name else [],
                                "source": "wiz_goal2_posture_issue",
                            }
                        )

        if {"read:all", "read:posture_issues"} & viewer_scopes:
            if policy_ids:
                pi_resp = _wiz_graphql_query(
                    gql_url,
                    wiz_token,
                    """
                    query($pids: [ID!]!) {
                      postureIssues(first: 50, filterBy: { policy: { equals: $pids } }) {
                        nodes {
                          id
                          name
                          status
                          severity
                          createdAt
                          policy { id name type creatorType }
                          groupEntity {
                            __typename
                            ... on PostureIssueGroupGraphEntity {
                              snapshot { id name type nativeType cloudPlatform }
                            }
                          }
                        }
                      }
                    }
                    """,
                    {"pids": policy_ids[:25]},
                )
                _collect_posture_issue_nodes(
                    ((pi_resp.get("data") or {}).get("postureIssues") or {}).get("nodes") or [],
                    require_prefix=False,
                )

            if not repo_records:
                for ldap in ldap_candidates:
                    pi_resp = _wiz_graphql_query(
                        gql_url,
                        wiz_token,
                        """
                        query($search: String) {
                          postureIssues(first: 50, filterBy: { search: $search }) {
                            nodes {
                              id
                              name
                              status
                              severity
                              createdAt
                              policy { id name type creatorType }
                              groupEntity {
                                __typename
                                ... on PostureIssueGroupGraphEntity {
                                  snapshot { id name type nativeType cloudPlatform }
                                }
                              }
                            }
                          }
                        }
                        """,
                        {"search": ldap},
                    )
                    _collect_posture_issue_nodes(
                        ((pi_resp.get("data") or {}).get("postureIssues") or {}).get("nodes") or [],
                        require_prefix=True,
                    )

    # Secondary fallback from local Goal 2 report if live Wiz yielded none
    if not policy_names or not repo_records:
        fb_policies, fb_repos = _extract_goal2_report_context(repo_root)
        for p in fb_policies:
            if p not in policy_names:
                policy_names.append(p)
        if not repo_records:
            repo_records.extend(fb_repos)

    # Sort repo candidates: OPEN / IN_PROGRESS first, then newest created_at descending
    def _repo_sort_key(rec: Dict[str, Any]) -> Tuple[int, str]:
        st = str(rec.get("status") or "").upper()
        active_rank = 1 if st in {"OPEN", "IN_PROGRESS"} else 0
        return (active_rank, str(rec.get("created_at") or ""))

    repo_records.sort(key=_repo_sort_key, reverse=True)
    ordered_repos: List[str] = []
    for rec in repo_records:
        r = str(rec.get("repo") or "")
        if r and r not in ordered_repos:
            ordered_repos.append(r)

    return {
        "ldap_candidates": ldap_candidates,
        "control_names": policy_names,
        "policy_names": policy_names,
        "wiz_target_repos": ordered_repos,
        "wiz_repo_records": repo_records[:15],
        "wiz_error": wiz_error,
    }


def _resolve_goal3_target_repo(
    explicit_target_repo: str,
    wiz_target_repos: List[str],
    project_id: str,
    auth_headers: Dict[str, str],
    repo_root: Path,
    gh_token: str,
) -> Dict[str, Any]:
    """
    Resolves the target GitHub repository (`owner/repo`) for Goal 3 without prompting:
      1. Explicit `--target-repo` / `TARGET_REPO` override (if provided)
      2. Live Wiz Goal 2 Posture Issue repository entities (OPEN/newest first), preferring the
         highest-priority accessible repo containing `.github/workflows/codemender.yml`
      3. WIF runner SA bindings fallback (excluding the local central repo if other candidates exist)
    """
    if explicit_target_repo:
        norm = _normalize_github_repo(explicit_target_repo)
        if norm:
            st, data, raw = _github_api_json(f"/repos/{norm}", gh_token)
            return {
                "repo": norm,
                "source": "explicit_cli_or_env",
                "accessible": st == 200 and isinstance(data, dict),
                "http_status": st,
                "repo_meta": data if isinstance(data, dict) else {},
                "error": "" if st == 200 else raw[:250],
                "candidate_repos": [norm],
            }

    # Build deduplicated candidate list: Wiz Posture Issue repos first, then WIF fallback
    candidates: List[Tuple[str, str]] = []
    seen: Set[str] = set()
    for r in wiz_target_repos:
        norm = _normalize_github_repo(r)
        if norm and norm.lower() not in seen:
            seen.add(norm.lower())
            candidates.append((norm, "wiz_goal2_posture_issue"))

    # Identify local central repo origin so WIF fallback deprioritizes it vs target app repos
    local_origin_repo = ""
    git_cfg = repo_root / ".git" / "config"
    if git_cfg.is_file():
        try:
            raw_git = git_cfg.read_text(encoding="utf-8", errors="ignore")
            m_url = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", raw_git)
            if m_url:
                local_origin_repo = _normalize_github_repo(m_url.group(1)).lower()
        except Exception:
            pass

    wif_repos, _ = _discover_student_github_targets(project_id, auth_headers, repo_root)
    for r in wif_repos:
        norm = _normalize_github_repo(r)
        if norm and norm.lower() not in seen and norm.lower() != local_origin_repo:
            seen.add(norm.lower())
            candidates.append((norm, "gcp_wif_binding"))

    if not candidates:
        return {
            "repo": "",
            "source": "none",
            "accessible": False,
            "http_status": 0,
            "repo_meta": {},
            "error": (
                "Could not auto-discover target GitHub repository from Goal 2 Wiz Posture Issues or GCP WIF. "
                "Complete Goal 2 or pass `--target-repo <owner>/<repo>`."
            ),
            "candidate_repos": [],
        }

    first_accessible: Optional[Dict[str, Any]] = None
    first_probe: Optional[Dict[str, Any]] = None

    for cand_repo, cand_src in candidates[:6]:
        st_r, data_r, raw_r = _github_api_json(f"/repos/{cand_repo}", gh_token)
        probe = {
            "repo": cand_repo,
            "source": cand_src,
            "accessible": st_r == 200 and isinstance(data_r, dict),
            "http_status": st_r,
            "repo_meta": data_r if isinstance(data_r, dict) else {},
            "error": "" if st_r == 200 else raw_r[:250],
            "candidate_repos": [c[0] for c in candidates],
        }
        if first_probe is None:
            first_probe = probe
        if not probe["accessible"]:
            continue
        if first_accessible is None:
            first_accessible = probe

        # Prefer the highest-priority accessible candidate that has codemender.yml configured
        st_wf, data_wf, _ = _github_api_json(f"/repos/{cand_repo}/actions/workflows?per_page=100", gh_token)
        if st_wf == 200 and isinstance(data_wf, dict):
            wfs = data_wf.get("workflows") or []
            has_cm = any(
                str(w.get("path") or "").strip().lower() == EXPECTED_WORKFLOW_PATH
                or _normalize_ws(str(w.get("name") or "")) == _normalize_ws(EXPECTED_WORKFLOW_NAME)
                for w in wfs
                if isinstance(w, dict)
            )
            if has_cm:
                probe["workflows_cache"] = wfs
                return probe

    return first_accessible or first_probe or {
        "repo": "",
        "source": "none",
        "accessible": False,
        "http_status": 0,
        "repo_meta": {},
        "error": "No accessible candidate target repository found.",
        "candidate_repos": [c[0] for c in candidates],
    }


def run_goal_3_target_repo_remediation_checks(
    project_id: str,
    auth_headers: Dict[str, str],
    repo_root: Path,
    student_info: Dict[str, Any],
    explicit_ldap: str = "",
    explicit_target_repo: str = "",
) -> List[Dict[str, Any]]:
    """
    Verifies Goal 3: Target Repository Remediation Workflow, Successful Action Run,
    GitHub Issue, and Linked Pull Request (auto-discovering target repo from Goal 2 Wiz Posture Issues).
    """
    checks: List[Dict[str, Any]] = []
    gh_token, gh_token_source = _get_github_token()

    # Discover student's Wiz Posture Policy names + target repo candidates from Goal 2 Wiz Posture Issues
    wiz_ctx = _fetch_wiz_controls_and_target_repos(
        project_id=project_id,
        auth_headers=auth_headers,
        student_info=student_info,
        repo_root=repo_root,
        explicit_ldap=explicit_ldap,
    )
    policy_names: List[str] = wiz_ctx.get("policy_names") or wiz_ctx["control_names"]
    ldap_candidates: List[str] = wiz_ctx["ldap_candidates"]

    repo_res = _resolve_goal3_target_repo(
        explicit_target_repo=explicit_target_repo,
        wiz_target_repos=wiz_ctx["wiz_target_repos"],
        project_id=project_id,
        auth_headers=auth_headers,
        repo_root=repo_root,
        gh_token=gh_token,
    )
    target_repo = str(repo_res.get("repo") or "")
    repo_accessible = bool(repo_res.get("accessible"))
    repo_error = str(repo_res.get("error") or "")

    print(
        f"      Target Repo: {target_repo or 'unresolved'} (source={repo_res.get('source')}, "
        f"accessible={repo_accessible}, gh_auth={gh_token_source}) | "
        f"Wiz Posture Policies: {len(policy_names)}"
    )

    auth_hint = ""
    if not repo_accessible:
        if gh_token_source == "unauthenticated":
            auth_hint = " Authenticate with `gh auth login` or set `GITHUB_TOKEN` if the target repo is private."
        elif repo_error:
            auth_hint = f" GitHub API error (HTTP {repo_res.get('http_status')}): {repo_error[:180]}"

    # -------------------------------------------------------------------------
    # STEP 1: CodeMender Workflow Definition (`CodeMender Security Suite (Slim)` in `codemender.yml`) (10 pts)
    # -------------------------------------------------------------------------
    print("[2/5] Checking Goal 3 / Step 1: CodeMender Workflow Definition (codemender.yml)...")
    p1_name = "Pillar 1: CodeMender Workflow Definition (codemender.yml)"

    matched_workflow: Optional[Dict[str, Any]] = None
    all_workflows: List[Dict[str, Any]] = []
    wf_file_exists = False
    wf_yaml_name = ""
    wf_uses_ref = ""
    wf_has_issue_comment_trigger = False
    wf_api_status = 0

    if target_repo and repo_accessible:
        cached_wfs = repo_res.get("workflows_cache")
        if isinstance(cached_wfs, list):
            all_workflows = cached_wfs
            wf_api_status = 200
        else:
            wf_api_status, data_wf, _ = _github_api_json(
                f"/repos/{target_repo}/actions/workflows?per_page=100", gh_token
            )
            if wf_api_status == 200 and isinstance(data_wf, dict):
                all_workflows = data_wf.get("workflows") or []

        for wf in all_workflows:
            if not isinstance(wf, dict):
                continue
            wpath = str(wf.get("path") or "").strip()
            wname = str(wf.get("name") or "").strip()
            if (
                wpath.lower() == EXPECTED_WORKFLOW_PATH
                and _normalize_ws(wname) == _normalize_ws(EXPECTED_WORKFLOW_NAME)
            ):
                matched_workflow = wf
                break

        # Verify `.github/workflows/codemender.yml` content directly on default branch
        st_file, data_file, _ = _github_api_json(
            f"/repos/{target_repo}/contents/{EXPECTED_WORKFLOW_PATH}", gh_token
        )
        if st_file == 200 and isinstance(data_file, dict) and data_file.get("content"):
            wf_file_exists = True
            try:
                raw_yaml = base64.b64decode(str(data_file["content"])).decode("utf-8", errors="replace")
                m_name = re.search(r"^\s*name\s*:\s*['\"]?(.+?)['\"]?\s*$", raw_yaml, re.MULTILINE)
                if m_name:
                    wf_yaml_name = m_name.group(1).strip()
                m_uses = re.search(r"^\s*uses\s*:\s*['\"]?([^\s'\"]+)['\"]?", raw_yaml, re.MULTILINE)
                if m_uses:
                    wf_uses_ref = m_uses.group(1).strip()
                wf_has_issue_comment_trigger = bool(re.search(r"\bissue_comment\s*:", raw_yaml))
            except Exception:
                pass

    wf_state_active = bool(matched_workflow and str(matched_workflow.get("state") or "").lower() == "active")
    wf_yaml_name_ok = _normalize_ws(wf_yaml_name) == _normalize_ws(EXPECTED_WORKFLOW_NAME)
    step1_ok = bool(repo_accessible and matched_workflow and wf_state_active and wf_file_exists and wf_yaml_name_ok)

    checks.append(
        make_check(
            check_id="1.1",
            pillar=p1_name,
            title="GitHub Action `CodeMender Security Suite (Slim)` Defined in `codemender.yml`",
            passed=step1_ok,
            max_points=10,
            earned_points=10 if step1_ok else 0,
            summary=(
                f"Verified active workflow `{EXPECTED_WORKFLOW_NAME}` at `{EXPECTED_WORKFLOW_PATH}` in target repo `{target_repo}` (workflow_id=`{matched_workflow.get('id')}`)."
                if step1_ok
                else (
                    f"Target repo `{target_repo or 'unresolved'}` could not be accessed.{auth_hint}"
                    if not repo_accessible
                    else (
                        f"Expected active GitHub Action `{EXPECTED_WORKFLOW_NAME}` in `{EXPECTED_WORKFLOW_PATH}` on `{target_repo}`, "
                        f"but found file_exists={wf_file_exists}, yaml_name=`{wf_yaml_name or 'missing'}`, active_workflow={wf_state_active}."
                    )
                )
            ),
            evidence={
                "target_repo": target_repo,
                "target_repo_source": repo_res.get("source"),
                "candidate_repos": repo_res.get("candidate_repos", []),
                "repo_accessible": repo_accessible,
                "github_auth_source": gh_token_source,
                "expected_workflow_name": EXPECTED_WORKFLOW_NAME,
                "expected_workflow_path": EXPECTED_WORKFLOW_PATH,
                "workflow_file_exists": wf_file_exists,
                "workflow_yaml_name": wf_yaml_name,
                "workflow_uses_ref": wf_uses_ref,
                "workflow_has_issue_comment_trigger": wf_has_issue_comment_trigger,
                "matched_workflow": {
                    "id": matched_workflow.get("id"),
                    "name": matched_workflow.get("name"),
                    "path": matched_workflow.get("path"),
                    "state": matched_workflow.get("state"),
                    "html_url": matched_workflow.get("html_url"),
                }
                if matched_workflow
                else None,
                "discovered_workflows": [
                    {"id": w.get("id"), "name": w.get("name"), "path": w.get("path"), "state": w.get("state")}
                    for w in all_workflows[:10]
                    if isinstance(w, dict)
                ],
            },
        )
    )

    # -------------------------------------------------------------------------
    # STEP 2: Successful Action Run Beginning with Student's Wiz Posture Policy (10 pts)
    # -------------------------------------------------------------------------
    print("[3/5] Checking Goal 3 / Step 2: Successful Action Run for Wiz Posture Policy...")
    p2_name = "Pillar 2: Successful Action Run for Wiz Posture Policy"

    matched_runs: List[Dict[str, Any]] = []
    matched_run_titles: Set[str] = set()
    recent_runs_preview: List[Dict[str, Any]] = []
    runs_api_status = 0

    if target_repo and repo_accessible:
        wf_id = matched_workflow.get("id") if matched_workflow else None
        runs_path = (
            f"/repos/{target_repo}/actions/workflows/{wf_id}/runs?per_page=50"
            if wf_id
            else f"/repos/{target_repo}/actions/runs?per_page=50"
        )
        runs_api_status, data_runs, _ = _github_api_json(runs_path, gh_token)
        raw_runs = (data_runs.get("workflow_runs") or []) if (runs_api_status == 200 and isinstance(data_runs, dict)) else []

        for r in raw_runs:
            if not isinstance(r, dict):
                continue
            r_path = str(r.get("path") or "").strip().lower()
            r_name = str(r.get("name") or "").strip()
            if not wf_id and r_path != EXPECTED_WORKFLOW_PATH and _normalize_ws(r_name) != _normalize_ws(EXPECTED_WORKFLOW_NAME):
                continue

            d_title = str(r.get("display_title") or "")
            r_status = str(r.get("status") or "").lower()
            r_conclusion = str(r.get("conclusion") or "").lower()
            if len(recent_runs_preview) < 8:
                recent_runs_preview.append(
                    {
                        "run_number": r.get("run_number"),
                        "display_title": d_title,
                        "status": r_status,
                        "conclusion": r_conclusion,
                        "event": r.get("event"),
                        "created_at": r.get("created_at"),
                    }
                )

            matched_pol = _matches_control_prefix(d_title, policy_names)
            if r_status == "completed" and r_conclusion == "success" and matched_pol:
                matched_runs.append(
                    {
                        "id": r.get("id"),
                        "run_number": r.get("run_number"),
                        "name": r_name,
                        "display_title": d_title,
                        "matched_policy": matched_pol,
                        "event": r.get("event"),
                        "status": r_status,
                        "conclusion": r_conclusion,
                        "actor": (r.get("actor") or {}).get("login") or "",
                        "created_at": r.get("created_at"),
                        "html_url": r.get("html_url"),
                        "succeeded_jobs": [],
                    }
                )
                matched_run_titles.add(_normalize_ws(d_title))

        # Inspect jobs for up to the 3 most recent matching successful runs to verify real jobs succeeded
        verified_runs_with_jobs: List[Dict[str, Any]] = []
        for mrun in matched_runs[:3]:
            rid = mrun.get("id")
            st_j, data_j, _ = _github_api_json(f"/repos/{target_repo}/actions/runs/{rid}/jobs?per_page=50", gh_token)
            if st_j == 200 and isinstance(data_j, dict):
                succ_jobs = [
                    {
                        "id": j.get("id"),
                        "name": j.get("name"),
                        "conclusion": j.get("conclusion"),
                    }
                    for j in (data_j.get("jobs") or [])
                    if isinstance(j, dict) and str(j.get("conclusion") or "").lower() == "success"
                ]
                mrun["succeeded_jobs"] = succ_jobs
                if succ_jobs:
                    verified_runs_with_jobs.append(mrun)

        if verified_runs_with_jobs:
            matched_runs = verified_runs_with_jobs + [r for r in matched_runs[3:]]
        else:
            # Keep matched_runs only if jobs API returned non-200; if jobs were fetched and 0 succeeded, exclude
            matched_runs = [r for r in matched_runs if r.get("succeeded_jobs")]

    step2_ok = len(matched_runs) > 0
    checks.append(
        make_check(
            check_id="2.1",
            pillar=p2_name,
            title="Successful Action Run Beginning with Student's Wiz Posture Policy Name",
            passed=step2_ok,
            max_points=10,
            earned_points=10 if step2_ok else 0,
            summary=(
                f"Found {len(matched_runs)} successful `{EXPECTED_WORKFLOW_NAME}` run(s) beginning with Wiz Posture Policy "
                f"`{matched_runs[0]['matched_policy']}` (e.g., Run #{matched_runs[0]['run_number']} `{matched_runs[0]['display_title']}`, "
                f"{len(matched_runs[0].get('succeeded_jobs') or [])} succeeded job(s))."
                if step2_ok
                else (
                    f"Target repo `{target_repo or 'unresolved'}` could not be accessed.{auth_hint}"
                    if not repo_accessible
                    else (
                        f"No custom Wiz Posture Policies starting with {ldap_candidates} were discovered to match workflow runs."
                        if not policy_names
                        else (
                            f"No completed `success` run of `{EXPECTED_WORKFLOW_NAME}` on `{target_repo}` had a title beginning with "
                            f"any student Wiz Posture Policy ({policy_names[:5]}) and at least one succeeded job."
                        )
                    )
                )
            ),
            evidence={
                "target_repo": target_repo,
                "student_wiz_posture_policies": policy_names[:10],
                "runs_api_http_status": runs_api_status,
                "matched_successful_run_count": len(matched_runs),
                "matched_successful_runs": matched_runs[:5],
                "recent_workflow_runs_preview": recent_runs_preview,
            },
        )
    )

    # -------------------------------------------------------------------------
    # STEP 3: GitHub Issue Created for the Action / Wiz Posture Policy (10 pts)
    # -------------------------------------------------------------------------
    print("[4/5] Checking Goal 3 / Step 3: GitHub Issue Created for Wiz Posture Policy...")
    p3_name = "Pillar 3: GitHub Issue Created for Wiz Posture Policy"

    matched_issues: List[Dict[str, Any]] = []
    matched_issue_numbers: Set[int] = set()
    issues_api_status = 0

    if target_repo and repo_accessible:
        issues_api_status, data_iss, _ = _github_api_json(
            f"/repos/{target_repo}/issues?state=all&per_page=100", gh_token
        )
        raw_issues = data_iss if (issues_api_status == 200 and isinstance(data_iss, list)) else []
        for iss in raw_issues:
            if not isinstance(iss, dict):
                continue
            # GitHub /issues endpoint returns PRs too; strictly exclude PRs here
            if "pull_request" in iss:
                continue
            ititle = str(iss.get("title") or "")
            matched_pol = _matches_control_prefix(ititle, policy_names)
            if not matched_pol:
                continue
            inum = iss.get("number")
            if isinstance(inum, int):
                matched_issue_numbers.add(inum)
            matched_issues.append(
                {
                    "number": inum,
                    "title": ititle,
                    "state": iss.get("state"),
                    "user": (iss.get("user") or {}).get("login") or "",
                    "labels": [str(lb.get("name") or "") for lb in (iss.get("labels") or []) if isinstance(lb, dict)],
                    "created_at": iss.get("created_at"),
                    "closed_at": iss.get("closed_at"),
                    "matched_policy": matched_pol,
                    "matches_succeeded_run_title": _normalize_ws(ititle) in matched_run_titles,
                    "html_url": iss.get("html_url"),
                }
            )

    step3_ok = len(matched_issues) > 0
    checks.append(
        make_check(
            check_id="3.1",
            pillar=p3_name,
            title="GitHub Issue Created for Wiz Posture Policy / Remediation Action (Open or Closed)",
            passed=step3_ok,
            max_points=10,
            earned_points=10 if step3_ok else 0,
            summary=(
                f"Found {len(matched_issues)} GitHub Issue(s) in `{target_repo}` matching Wiz Posture Policy "
                f"`{matched_issues[0]['matched_policy']}` (e.g., Issue #{matched_issues[0]['number']} "
                f"`{matched_issues[0]['title']}`, state=`{matched_issues[0]['state']}`, author=`{matched_issues[0]['user']}`)."
                if step3_ok
                else (
                    f"Target repo `{target_repo or 'unresolved'}` could not be accessed.{auth_hint}"
                    if not repo_accessible
                    else (
                        f"No GitHub Issue (open or closed) in `{target_repo}` matched a student Wiz Posture Policy ({policy_names[:5]})."
                    )
                )
            ),
            evidence={
                "target_repo": target_repo,
                "accepted_states": ["open", "closed"],
                "issues_api_http_status": issues_api_status,
                "matched_issue_count": len(matched_issues),
                "matched_issue_numbers": sorted(matched_issue_numbers, reverse=True)[:20],
                "matched_issues": matched_issues[:10],
            },
        )
    )

    # -------------------------------------------------------------------------
    # STEP 4: Pull Request Created as a Result of the Issue (10 pts)
    # -------------------------------------------------------------------------
    print("[5/5] Checking Goal 3 / Step 4: Pull Request Created from Remediation Issue...")
    p4_name = "Pillar 4: Pull Request Created from Remediation Issue"

    matched_prs: List[Dict[str, Any]] = []
    pulls_api_status = 0
    all_prs_preview: List[Dict[str, Any]] = []

    if target_repo and repo_accessible:
        pulls_api_status, data_prs, _ = _github_api_json(
            f"/repos/{target_repo}/pulls?state=all&per_page=100", gh_token
        )
        raw_prs = data_prs if (pulls_api_status == 200 and isinstance(data_prs, list)) else []

        closing_re = re.compile(r"(?i)\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s*#(\d+)\b")
        generic_ref_re = re.compile(r"(?<![A-Za-z0-9_])#(\d+)\b")

        prs_by_num: Dict[int, Dict[str, Any]] = {}
        for pr in raw_prs:
            if not isinstance(pr, dict):
                continue
            pnum = pr.get("number")
            if isinstance(pnum, int):
                prs_by_num[pnum] = pr
            ptitle = str(pr.get("title") or "")
            pbody = str(pr.get("body") or "")
            puser = str((pr.get("user") or {}).get("login") or "")
            phead = str((pr.get("head") or {}).get("ref") or "")
            pbase = str((pr.get("base") or {}).get("ref") or "")
            pstate = str(pr.get("state") or "")
            pmerged = pr.get("merged_at")

            if len(all_prs_preview) < 5:
                all_prs_preview.append(
                    {
                        "number": pnum,
                        "title": ptitle,
                        "state": "merged" if pmerged else pstate,
                        "user": puser,
                        "head_branch": phead,
                    }
                )

            has_cm_meta = "codemender-batch-metadata" in pbody
            has_cm_branch = phead.lower().startswith("codemender/")
            has_cm_text = ("codemender" in ptitle.lower()) or ("codemender" in pbody.lower())
            is_bot_author = puser.lower().endswith("[bot]")
            codemender_attributed = has_cm_meta or has_cm_branch or has_cm_text or is_bot_author

            closing_nums = [int(x) for x in closing_re.findall(pbody)]
            linked_closing = sorted({n for n in closing_nums if n in matched_issue_numbers})

            linked_generic: List[int] = []
            if not linked_closing and (has_cm_meta or has_cm_branch):
                ref_nums = [int(x) for x in generic_ref_re.findall(f"{ptitle}\n{pbody}")]
                linked_generic = sorted({n for n in ref_nums if n in matched_issue_numbers})

            linked_issues = linked_closing or linked_generic
            if linked_issues and codemender_attributed:
                matched_prs.append(
                    {
                        "number": pnum,
                        "title": ptitle,
                        "state": "merged" if pmerged else pstate,
                        "raw_state": pstate,
                        "merged_at": pmerged,
                        "draft": bool(pr.get("draft")),
                        "user": puser,
                        "head_branch": phead,
                        "base_branch": pbase,
                        "linked_issue_numbers": linked_issues,
                        "link_method": "closing_keyword" if linked_closing else "codemender_issue_ref",
                        "has_codemender_metadata": has_cm_meta,
                        "html_url": pr.get("html_url"),
                    }
                )

        # Fallback: inspect GitHub issue timelines for cross-referenced PRs if no direct body reference matched
        if not matched_prs and matched_issue_numbers and prs_by_num:
            for inum in sorted(matched_issue_numbers, reverse=True)[:5]:
                st_tl, data_tl, _ = _github_api_json(
                    f"/repos/{target_repo}/issues/{inum}/timeline?per_page=50", gh_token
                )
                if st_tl != 200 or not isinstance(data_tl, list):
                    continue
                for ev in data_tl:
                    if not isinstance(ev, dict):
                        continue
                    src_issue = (ev.get("source") or {}).get("issue") or {}
                    if not isinstance(src_issue, dict) or not src_issue.get("pull_request"):
                        continue
                    pr_num = src_issue.get("number")
                    if isinstance(pr_num, int) and pr_num in prs_by_num:
                        pr = prs_by_num[pr_num]
                        puser = str((pr.get("user") or {}).get("login") or "")
                        phead = str((pr.get("head") or {}).get("ref") or "")
                        pbody = str(pr.get("body") or "")
                        pmerged = pr.get("merged_at")
                        matched_prs.append(
                            {
                                "number": pr_num,
                                "title": str(pr.get("title") or ""),
                                "state": "merged" if pmerged else str(pr.get("state") or ""),
                                "raw_state": str(pr.get("state") or ""),
                                "merged_at": pmerged,
                                "draft": bool(pr.get("draft")),
                                "user": puser,
                                "head_branch": phead,
                                "base_branch": str((pr.get("base") or {}).get("ref") or ""),
                                "linked_issue_numbers": [inum],
                                "link_method": "issue_timeline_cross_reference",
                                "has_codemender_metadata": "codemender-batch-metadata" in pbody,
                                "html_url": pr.get("html_url"),
                            }
                        )
                if matched_prs:
                    break

        # Fallback 2: Handle aggregated CodeMender draft PRs whose `Closes #N` line was
        # overwritten by a subsequent `scan` run calling `gh pr edit` (where ISSUE_NUM is empty).
        # Requires both matched Posture-Policy Issues (Step 3) AND a genuine CodeMender PR
        # (`codemender-batch-metadata` + `codemender/` branch) correlated by remediation run
        # timestamp window or Wiz Green Agent remediation metadata.
        if not matched_prs and matched_issue_numbers:
            issue_dts = [
                (iss.get("number"), _parse_iso_utc(str(iss.get("created_at") or "")))
                for iss in matched_issues
                if isinstance(iss.get("number"), int)
            ]
            valid_issue_dts = [(n, dt) for n, dt in issue_dts if dt is not None]
            earliest_issue_dt = min((dt for _, dt in valid_issue_dts), default=None)

            run_dts = [
                (r.get("run_number"), _parse_iso_utc(str(r.get("created_at") or "")), r)
                for r in matched_runs
            ]
            valid_run_dts = [(rn, dt, r) for rn, dt, r in run_dts if dt is not None]

            for pr in raw_prs:
                if not isinstance(pr, dict):
                    continue
                pnum = pr.get("number")
                ptitle = str(pr.get("title") or "")
                pbody = str(pr.get("body") or "")
                puser = str((pr.get("user") or {}).get("login") or "")
                phead = str((pr.get("head") or {}).get("ref") or "")
                pbase = str((pr.get("base") or {}).get("ref") or "")
                pstate = str(pr.get("state") or "")
                pmerged = pr.get("merged_at")
                pcreated = str(pr.get("created_at") or "")
                pupdated = str(pr.get("updated_at") or "")
                pr_dt = _parse_iso_utc(pcreated)

                has_cm_meta = "codemender-batch-metadata" in pbody
                has_cm_branch = phead.lower().startswith("codemender/")
                if not (has_cm_meta and has_cm_branch):
                    continue

                # Check correlation with a matched successful Posture-Policy workflow run
                # (PR created within [-5 min, +60 min] of a matched run start)
                correlated_runs: List[int] = []
                if pr_dt is not None:
                    for rn, rdt, _ in valid_run_dts:
                        delta_s = (pr_dt - rdt).total_seconds()
                        if -300 <= delta_s <= 3600 and isinstance(rn, int):
                            correlated_runs.append(rn)

                has_green_agent_provenance = (
                    "green agent" in pbody.lower()
                    and (earliest_issue_dt is None or pr_dt is None or pr_dt >= earliest_issue_dt)
                )

                if correlated_runs or has_green_agent_provenance:
                    # Attribute the most recent matched issue created on or before the PR
                    prior_issues = [
                        n for n, idt in valid_issue_dts if pr_dt is None or idt <= pr_dt
                    ]
                    corr_issues = sorted(prior_issues, reverse=True)[:3] if prior_issues else sorted(matched_issue_numbers, reverse=True)[:1]
                    link_method = (
                        "codemender_remediation_run_correlation"
                        if correlated_runs
                        else "codemender_green_agent_metadata"
                    )
                    matched_prs.append(
                        {
                            "number": pnum,
                            "title": ptitle,
                            "state": "merged" if pmerged else pstate,
                            "raw_state": pstate,
                            "merged_at": pmerged,
                            "draft": bool(pr.get("draft")),
                            "user": puser,
                            "head_branch": phead,
                            "base_branch": pbase,
                            "created_at": pcreated,
                            "updated_at": pupdated,
                            "linked_issue_numbers": corr_issues,
                            "correlated_run_numbers": correlated_runs,
                            "has_green_agent_provenance": has_green_agent_provenance,
                            "link_method": link_method,
                            "has_codemender_metadata": has_cm_meta,
                            "html_url": pr.get("html_url"),
                        }
                    )

    step4_ok = len(matched_prs) > 0
    checks.append(
        make_check(
            check_id="4.1",
            pillar=p4_name,
            title="Pull Request Created as a Result of the Remediation Issue (Open, Closed, or Merged)",
            passed=step4_ok,
            max_points=10,
            earned_points=10 if step4_ok else 0,
            summary=(
                f"Found {len(matched_prs)} Pull Request(s) in `{target_repo}` created from matched remediation issue(s) "
                f"(e.g., PR #{matched_prs[0]['number']} `{matched_prs[0]['title']}`, state=`{matched_prs[0]['state']}`, "
                f"branch=`{matched_prs[0]['head_branch']}`, issue `#{matched_prs[0]['linked_issue_numbers'][0]}`, "
                f"via `{matched_prs[0]['link_method']}`)."
                if step4_ok
                else (
                    f"Target repo `{target_repo or 'unresolved'}` could not be accessed.{auth_hint}"
                    if not repo_accessible
                    else (
                        f"No Pull Request (open, closed, or merged) in `{target_repo}` was found linking back to a matched "
                        f"Posture-Policy Issue ({sorted(matched_issue_numbers, reverse=True)[:10]})."
                    )
                )
            ),
            evidence={
                "target_repo": target_repo,
                "accepted_states": ["open", "closed", "merged"],
                "pulls_api_http_status": pulls_api_status,
                "matched_pr_count": len(matched_prs),
                "matched_prs": matched_prs[:10],
                "repo_prs_preview": all_prs_preview,
            },
        )
    )

    return checks


def execute_goal_checks(
    goal_id: str,
    project_id: str,
    project_number: str,
    auth_headers: Dict[str, str],
    repo_root: Path,
    student_info: Optional[Dict[str, Any]] = None,
    explicit_ldap: str = "",
    explicit_target_repo: str = "",
) -> List[Dict[str, Any]]:
    if goal_id == "goal-1-environment-setup":
        return run_goal_1_environment_setup_checks(project_id, project_number, auth_headers, repo_root)
    if goal_id == "goal-2-wiz-resources":
        return run_goal_2_wiz_resources_checks(
            project_id=project_id,
            auth_headers=auth_headers,
            repo_root=repo_root,
            student_info=student_info or {},
            explicit_ldap=explicit_ldap,
        )
    if goal_id == "goal-3-target-repo-remediation":
        return run_goal_3_target_repo_remediation_checks(
            project_id=project_id,
            auth_headers=auth_headers,
            repo_root=repo_root,
            student_info=student_info or {},
            explicit_ldap=explicit_ldap,
            explicit_target_repo=explicit_target_repo,
        )
    return []


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify [Lab 2] AI-driven Software Vulnerability Management with Wiz & CodeMender "
            "goal completion and generate a cryptographically attested Markdown report."
        )
    )
    parser.add_argument("--project-id", help="GCP project ID (auto-detected if omitted)", default=None)
    parser.add_argument("--student-id", help="Student email or identifier", default=None)
    parser.add_argument(
        "--student-ldap",
        help="Optional student LDAP prefix override for Wiz resource validation (auto-detected if omitted)",
        default=os.environ.get("STUDENT_LDAP", ""),
    )
    parser.add_argument(
        "--target-repo",
        dest="target_repo",
        help="Optional GitHub target repository override (`owner/repo`) for Goal 3 (auto-discovered from Goal 2 Wiz Posture Issues if omitted)",
        default=os.environ.get("TARGET_REPO", ""),
    )
    parser.add_argument(
        "--lab-id",
        "--lab",
        dest="lab_id",
        help=f"Lab identifier (defaults to '{LAB_METADATA.get('lab_id', 'lab_2')}')",
        default=os.environ.get("ASSESSMENT_LAB_ID") or LAB_METADATA.get("lab_id", "lab_2"),
    )
    parser.add_argument(
        "--goal",
        dest="goal",
        help="Lab goal identifier (auto-selects next uncompleted goal if omitted). Short aliases like '1', 'goal-1', or 'setup' are also accepted.",
        default=os.environ.get("ASSESSMENT_GOAL_ID") or None,
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-run validation even if the target goal has already been validated and completed.",
    )
    parser.add_argument(
        "--list-goals",
        action="store_true",
        help="List all registered lab goals and their steps, then exit.",
    )
    parser.add_argument(
        "--check-progress",
        action="store_true",
        help="Check and display the student's progress and dashboard link without re-running checks.",
    )
    parser.add_argument(
        "--output",
        help="Output Markdown file path (defaults to assessment_report_<goal_id>.md)",
        default=None,
    )
    parser.add_argument(
        "--submit-url",
        "--waa-url",
        dest="submit_url",
        help="Web Assessor URL or submission endpoint (or set WEB_ASSESSOR_URL / ASSESSOR_SUBMIT_URL). Saved after first use.",
        default=os.environ.get("WEB_ASSESSOR_URL") or os.environ.get("ASSESSOR_SUBMIT_URL", ""),
    )
    parser.add_argument(
        "--enrollment-key",
        "--cohort-key",
        dest="enrollment_key",
        help="Cohort enrollment key required when pushing to Web Assessor (or set ASSESSOR_ENROLLMENT_KEY / COHORT_ENROLLMENT_KEY). Saved after first use.",
        default=os.environ.get("ASSESSOR_ENROLLMENT_KEY") or os.environ.get("COHORT_ENROLLMENT_KEY", ""),
    )
    args = parser.parse_args()

    this_file = Path(__file__).resolve()
    if ".agents" in this_file.parts:
        idx = this_file.parts.index(".agents")
        repo_root = Path(*this_file.parts[:idx])
    elif len(this_file.parents) > 1 and this_file.parent.name == "scripts":
        repo_root = this_file.parents[1]
    else:
        repo_root = Path.cwd()
    state = _load_assessment_state(repo_root)

    if args.submit_url and args.submit_url.strip():
        state["submit_url"] = _normalize_submit_url(args.submit_url.strip())
        args.submit_url = state["submit_url"]
    elif state.get("submit_url"):
        args.submit_url = str(state["submit_url"])
    elif os.environ.get("WEB_ASSESSOR_URL") or os.environ.get("ASSESSOR_SUBMIT_URL"):
        args.submit_url = _normalize_submit_url(os.environ.get("WEB_ASSESSOR_URL") or os.environ.get("ASSESSOR_SUBMIT_URL") or "")
        state["submit_url"] = args.submit_url

    if args.enrollment_key and args.enrollment_key.strip():
        state["enrollment_key"] = args.enrollment_key.strip()
    elif state.get("enrollment_key"):
        args.enrollment_key = str(state["enrollment_key"])
    elif os.environ.get("ASSESSOR_ENROLLMENT_KEY") or os.environ.get("COHORT_ENROLLMENT_KEY"):
        args.enrollment_key = (os.environ.get("ASSESSOR_ENROLLMENT_KEY") or os.environ.get("COHORT_ENROLLMENT_KEY") or "").strip()
        state["enrollment_key"] = args.enrollment_key

    if args.student_id and args.student_id.strip():
        state["student_id"] = args.student_id.strip()
    elif state.get("student_id"):
        args.student_id = str(state["student_id"])

    if args.project_id and args.project_id.strip():
        state["project_id"] = args.project_id.strip()
    elif state.get("project_id"):
        args.project_id = str(state["project_id"])

    _save_assessment_state(repo_root, state)

    if args.check_progress:
        base_waa = _get_base_waa_url(args.submit_url or state.get("submit_url", ""))
        student_id = (args.student_id or state.get("student_id") or "").strip()
        print("=" * 76)
        print("WEB ASSESSOR PROGRESS LOOKUP")
        print("=" * 76)
        if base_waa:
            print(f"Web Assessor URL    : {base_waa}")
            print(f"Progress Dashboard  : {base_waa}/progress")
        else:
            print("NOTE: Web Assessor URL not configured. Pass --submit-url <URL>.")
        if student_id:
            print(f"Student Identifier  : {student_id}")
        completed_map = state.get("completed_goals") or {}
        print(f"Locally Completed   : {len(completed_map)} goals ({', '.join(completed_map.keys()) if completed_map else 'none'})")
        print("=" * 76)
        return 0

    if args.list_goals:
        completed_map = state.get("completed_goals") or {}
        enriched = []
        for gid, gdef in GOAL_REGISTRY.items():
            enriched.append({
                **gdef,
                "completed": gid in completed_map,
                "completion_info": completed_map.get(gid),
            })
        print(json.dumps(enriched, indent=2))
        return 0

    explicit_goal_requested = bool(args.goal and str(args.goal).strip())
    if explicit_goal_requested:
        raw_goal = str(args.goal).strip()
        goal_id = GOAL_ALIASES.get(raw_goal, raw_goal)
    else:
        goal_id = _resolve_next_uncompleted_goal(state)
        raw_goal = goal_id

    if goal_id not in GOAL_REGISTRY:
        print(
            f"ERROR: Unknown goal '{raw_goal}'. Valid goals: {', '.join(GOAL_REGISTRY.keys())}",
            file=sys.stderr,
        )
        return 2

    goal_def = GOAL_REGISTRY[goal_id]
    if not goal_def.get("implemented", False):
        print(
            f"ERROR: Goal '{goal_id}' ({goal_def['title']}) verification steps are not yet enabled in this lab version.",
            file=sys.stderr,
        )
        return 2

    completed_goals = state.get("completed_goals") or {}
    if goal_id in completed_goals and not args.force:
        next_goal_id = _resolve_next_uncompleted_goal(state)
        comp_info = completed_goals[goal_id]
        print(
            f"NOTICE: Goal '{goal_id}' ({goal_def['title']}) has already been validated and completed "
            f"({comp_info.get('earned_points', goal_def['max_points'])}/{comp_info.get('max_points', goal_def['max_points'])} pts, report: {comp_info.get('report_path', '')}).\n"
            f"Per grading policy, completed goals are only re-validated when explicitly requested (--force).\n"
            f"Next goal to evaluate: '{next_goal_id}' ({GOAL_REGISTRY[next_goal_id]['title']})."
        )
        return 0

    goal_number = goal_def["goal_number"]
    goal_title = str(goal_def["title"])
    submission_id = str(uuid.uuid4())

    default_out = f"assessment_report_{goal_id}.md"
    if args.output:
        out_path = Path(args.output)
        if not out_path.is_absolute():
            out_path = (Path.cwd() / out_path).resolve()
    else:
        out_path = (repo_root / default_out).resolve()

    print(f"[1/6] Resolving GCP credentials, project metadata, and student identity for {goal_id}...")
    access_token, token_source = get_access_token()
    project_id = resolve_project_id(args.project_id, repo_root)
    auth_headers = {
        "Authorization": f"Bearer {access_token}",
        "x-goog-user-project": project_id,
    }
    student_info = resolve_student_identity(
        access_token=access_token,
        project_id=project_id,
        auth_headers=auth_headers,
        explicit_student_id=args.student_id,
    )
    project_meta = get_project_metadata(project_id, auth_headers)
    state["project_id"] = project_id
    state["student_id"] = student_info["student_id"]
    _save_assessment_state(repo_root, state)

    print(
        f"      Project: {project_meta['project_id']} (#{project_meta['project_number']}) | "
        f"Goal: {goal_id} | Student: {student_info['student_id']} | "
        f"Principal: {student_info['authenticated_principal_email']} ({token_source})"
    )

    all_checks = execute_goal_checks(
        goal_id=goal_id,
        project_id=project_id,
        project_number=str(project_meta.get("project_number") or ""),
        auth_headers=auth_headers,
        repo_root=repo_root,
        student_info=student_info,
        explicit_ldap=getattr(args, "student_ldap", ""),
        explicit_target_repo=getattr(args, "target_repo", ""),
    )

    earned_points = sum(c["earned_points"] for c in all_checks)
    max_points = sum(c["max_points"] for c in all_checks)
    passed_checks = sum(1 for c in all_checks if c["passed"])
    total_checks = len(all_checks)
    pct = round((earned_points / max_points) * 100.0, 1) if max_points else 0.0

    step_breakdown = []
    pillar_breakdown = []
    for step_meta in goal_def.get("steps", []):
        sid = step_meta["step_id"]
        stitle = step_meta["title"]
        pname = step_meta["pillar"]
        s_items = [c for c in all_checks if c.get("step_id") == sid or c.get("pillar") == pname]
        s_passed = sum(1 for c in s_items if c["passed"])
        s_total = len(s_items)
        s_earned = sum(c["earned_points"] for c in s_items)
        s_max = sum(c["max_points"] for c in s_items)
        step_breakdown.append(
            {
                "step_id": sid,
                "step_number": step_meta["step_number"],
                "step_title": stitle,
                "passed_checks": s_passed,
                "total_checks": s_total,
                "earned_points": s_earned,
                "max_points": s_max,
            }
        )
        pillar_breakdown.append(
            {
                "pillar": pname,
                "passed_checks": s_passed,
                "total_checks": s_total,
                "earned_points": s_earned,
                "max_points": s_max,
            }
        )

    now_dt = datetime.datetime.now(datetime.timezone.utc)
    ts_unix = int(now_dt.timestamp())
    ts_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    lab_id = (getattr(args, "lab_id", None) or LAB_METADATA.get("lab_id", "lab_2")).strip()
    lab_number = int(LAB_METADATA.get("lab_number", 2))
    lab_title = str(
        LAB_METADATA.get(
            "title",
            "AI-driven Software Vulnerability Management with Wiz & CodeMender",
        )
    )

    canonical_payload: Dict[str, Any] = {
        "schema_version": "lab-assessment/v2",
        "metadata": {
            "lab_id": lab_id,
            "lab_number": lab_number,
            "lab_title": lab_title,
            "goal_id": goal_id,
            "goal_number": goal_number,
            "goal_title": goal_title,
            "submission_id": submission_id,
            "generated_at_utc": ts_iso,
            "generated_at_unix": ts_unix,
            "credential_source": token_source,
        },
        "student_identity": student_info,
        "project": project_meta,
        "summary": {
            "lab_id": lab_id,
            "goal_id": goal_id,
            "earned_points": earned_points,
            "max_points": max_points,
            "percentage": pct,
            "passed_checks": passed_checks,
            "total_checks": total_checks,
            "overall_status": "PASS" if earned_points == max_points else "PARTIAL" if pct >= 70.0 else "FAIL",
            "step_breakdown": step_breakdown,
            "pillar_breakdown": pillar_breakdown,
        },
        "checks": all_checks,
    }

    canonical_bytes = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    pretty_canonical_json = json.dumps(canonical_payload, indent=2, sort_keys=True)

    print("[6/6] Minting Google-signed RS256 OIDC attestation JWT & writing Markdown report...")
    attestation = mint_google_signed_attestation_jwt(
        project_id=project_id,
        auth_headers=auth_headers,
        student_id=student_info["student_id"],
        principal_email=student_info["authenticated_principal_email"],
        goal_id=goal_id,
        submission_id=submission_id,
        earned_points=earned_points,
        max_points=max_points,
        payload_sha256=payload_sha256,
        timestamp_unix=ts_unix,
        lab_id=lab_id,
    )

    md_content = render_markdown_report(
        canonical_payload=canonical_payload,
        canonical_json_str=pretty_canonical_json,
        payload_sha256=payload_sha256,
        attestation=attestation,
    )
    out_path.write_text(md_content, encoding="utf-8")

    state["lab_id"] = lab_id
    if earned_points == max_points and max_points > 0:
        state.setdefault("completed_goals", {})[goal_id] = {
            "completed_at_utc": ts_iso,
            "earned_points": earned_points,
            "max_points": max_points,
            "report_path": out_path.name,
        }
    _save_assessment_state(repo_root, state)

    print("")
    print("=" * 76)
    print(f"GOAL VERIFICATION COMPLETE: {earned_points}/{max_points} pts ({pct}%) — {passed_checks}/{total_checks} checks passed")
    print(f"Assessed Lab      : {lab_id} ({lab_title})")
    print(f"Assessed Goal     : {goal_id} ({goal_title})")
    print(f"Submission Nonce  : {submission_id}")
    print(f"Student Principal : {student_info['authenticated_principal_email']}")
    print(f"GCP Project       : {project_meta['project_id']} (#{project_meta['project_number']})")
    print(f"Payload SHA-256   : {payload_sha256}")
    print(f"Attestation Status: {attestation.get('status')} (Google OIDC verified={attestation.get('google_tokeninfo_verified')})")
    print(f"Markdown Report   : {out_path}")

    submit_url = (args.submit_url or "").strip()
    if submit_url:
        submit_url = _normalize_submit_url(submit_url)
        enrollment_key = (args.enrollment_key or "").strip()
        if not enrollment_key:
            print(
                "ERROR: Submitting to Web Assessor requires `--enrollment-key <COHORT_KEY>` (or `ASSESSOR_ENROLLMENT_KEY` env var).",
                file=sys.stderr,
            )
            return 2
        print(f"Submitting Goal report directly to Web Assessor ({submit_url})...")
        sub_res = submit_report_to_assessor(
            submit_url=submit_url,
            enrollment_key=enrollment_key,
            canonical_payload=canonical_payload,
            payload_sha256=payload_sha256,
            attestation=attestation,
            md_content=md_content,
        )
        print(f"Web Assessor Push : HTTP {sub_res['http_status']} (accepted={sub_res['accepted']})")
        print(f"Assessor Response : {json.dumps(sub_res['response'])}")
        base_waa = _get_base_waa_url(submit_url)
        if base_waa:
            print(f"Student Dashboard : {base_waa}/progress")
    else:
        print("NOTE: Web Assessor URL not configured. To submit grades, pass --submit-url <URL> and --enrollment-key <KEY>.")
    print("=" * 76)
    return 0


if __name__ == "__main__":
    sys.exit(main())
