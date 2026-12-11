---
name: verify-deployment
description: Strictly on-demand verification and assessment skill. Evaluates and grades student completion of incremental goals for [Lab 2] AI-driven Software Vulnerability Management with Wiz & CodeMender ONLY when the student explicitly requests grading, verification, or scoring. NEVER invoke automatically after deployment, terraform, or configuration steps.
---

# [Lab 2] AI-driven Software Vulnerability Management with Wiz & CodeMender — Goal-Based Verification & Assessment Skill (`lab_2`)

Use this skill whenever a student asks to **verify their progress**, **assess/grade a completed lab goal**, or **submit their goal report (`assessment_report_<goal_id>.md`)** for **[Lab 2] AI-driven Software Vulnerability Management with Wiz & CodeMender** (`lab_2`) to the Web Assessor application.

## Lab & Curriculum Association (Lab 2)
- **Target Lab**: `[Lab 2] AI-driven Software Vulnerability Management with Wiz & CodeMender` (`lab_2` / `lab-02-wiz-codemender-vulnerability-management`)
- **Structure**: **Labs contain Goals. Goals contain Steps.**
- Every goal evaluated by this skill (`goal-1-environment-setup`, `goal-2-wiz-resources`, `goal-3-target-repo-remediation`, ...) belongs to **Lab 2** and reports under `lab_2` in the Web Assessor Application (WAA).

## Mandatory Operating Rules for the Grading Skill & Antigravity

1. **Strict On-Demand Invocation Policy (Student Request Required — Never Auto-Run After Deployment)**:
   - **Never Automatically Grade After Deployment**: Antigravity and the grading skill MUST NEVER automatically invoke or execute `verify_environment.py`, `verify_lab.py`, or any assessment checks after completing a deployment step, Terraform apply, cloud resource provisioning, script execution, or code edit.
   - **Explicit Student Trigger Only**: Verification must only be triggered when the student explicitly and directly asks for grading, verification, progress assessment, or score submission (e.g., *"grade Goal 1"*, *"verify my lab"*, *"assess my progress"*, *"submit my score to WAA"*).
   - **Post-Deployment Protocol**: After completing any deployment or setup command requested by the student, Antigravity must:
     - Report the status and outputs of the operation clearly.
     - Halt execution without running the grading skill.
     - Optionally inform the student: *"Setup is complete. Whenever you are ready for this milestone to be evaluated, let me know and I will run the grading verification."*

2. **Strict Read-Only Verification Policy (Zero Workspace or Environment Mutations)**:
   - **The grading skill must strictly limit itself to verifying whether steps and goals were met.**
   - **The skill MUST NEVER modify the existing workspace or deployed environment**: The skill can never create, edit, patch, delete, or alter any files, source code, configuration files, terraform definitions, database entries, GCP resources, or cloud infrastructure—even if it detects that a prerequisite or component it is looking for is missing, misconfigured, or failing.
   - If something expected is missing or failing, the skill must simply mark the corresponding check as `FAIL`, assign 0 points, record the diagnostic reason in the assessment report, and exit cleanly without attempting any modification or remediation.

3. **Mandatory Instruction to Antigravity (Zero Automated Remediation During Grading)**:
   - **Antigravity MUST NEVER modify the existing workspace or deployed environment** in case there is something missing that the grading skill is looking for for grading.
   - When requested to verify or grade student progress, Antigravity must execute the grading verification as an objective, hands-off observer. Antigravity is strictly forbidden from "pre-fixing", patching files, deploying infrastructure, creating service accounts, applying terraform, or modifying code before or during the grading process to force checks to pass.
   - If checks fail or resources are missing, Antigravity must strictly report the objective results, score, and failures as reflected in the generated report to the student. Remediation is exclusively the student's task, and Antigravity may only assist in making changes if the student explicitly instructs Antigravity to perform a specific remediation *after* grading has concluded.

4. **Sequential Goal Progression Only (Do Not Re-Validate Completed Goals Unless Requested)**:
   - **Only run a validation for an already executed and completed goal if explicitly requested by the student.**
   - Once a goal has been validated (`PASS` / `100/100`, recorded in `.agents/skills/verify-deployment/.assessment_state.json`), the skill **must only evaluate the next unvalidated goal** upon the student's request.
   - If the student explicitly asks to re-run an already completed goal, pass `--goal <goal_id> --force`. Otherwise, omit `--goal` (or pass the next goal ID) so `verify_environment.py` automatically selects the next uncompleted goal.

5. **Ask for Cohort Key & Web Assessor URL on First Run and Remember Them**:
   - At the very beginning (on the first grading/verification request), check `.agents/skills/verify-deployment/.assessment_state.json` (and environment variables `ASSESSOR_ENROLLMENT_KEY` / `WEB_ASSESSOR_URL`).
   - If the **Cohort Enrollment Key** or **Web Assessor URL** is not yet saved, **ask the student upfront in chat for both**:
     - **Web Assessor URL** (e.g., `https://<waa-host>`)
     - **Cohort Enrollment Key** (e.g., `COHORT-2026-ASSESSOR`)
     Example prompt:
     > *"Before we proceed with grading, please provide the **Web Assessor URL** (e.g., `https://<waa-host>`) and your **Cohort Enrollment Key** so I can evaluate your progress and submit your verified grade."*
   - Pass `--submit-url "<WAA_URL>" --enrollment-key "<COHORT_KEY>"` on that first run.
   - `verify_environment.py` automatically normalizes and persists `submit_url` and `enrollment_key` (along with `student_id` and `project_id`) in `.agents/skills/verify-deployment/.assessment_state.json` (gitignored) and loads them automatically on all future runs so **you never prompt the student for either again**.

---

## Goal-Based Incremental Assessment Model

Students complete the lab across sequential **Goals** totaling **100 points across Lab 2** (`20` + `40` + `40`):
- **Goal 1**: 20 points (4 steps × 5 pts)
- **Goal 2**: 40 points (4 steps × 10 pts)
- **Goal 3**: 40 points (4 steps × 10 pts)
- Because later goals may modify or build upon earlier state, **each Goal is verified and submitted independently** as the student completes it.
- The Web Assessor registers each completed Goal in the student's permanent record (`student_goal_grades`, retaining the **highest valid score** per goal if re-submitted) without overwriting or invalidating previously completed goals.

### Registered Lab Goals (`--list-goals`)

#### `goal-1-environment-setup` — **Goal 1: Google Cloud Infrastructure Setup (20 Points Total — 7 Checks)**
Verifies that the student provisioned all collapsed-mode (`./setup.sh --collapsed`) Google Cloud infrastructure components required for CodeMender Slim. Goal 1 performs **pure GCP checks only (zero live Wiz API calls)**; live Wiz MCP authentication and target GitHub repo verification are assessed in Goal 2.

1. **Step 1 — Core GCP APIs, Service Accounts & Least-Privilege IAM (5 pts)**
   - **1.1 Required Google Cloud APIs Enabled (2 pts)**: Verifies `artifactregistry.googleapis.com`, `run.googleapis.com`, `secretmanager.googleapis.com`, `aiplatform.googleapis.com`, `logging.googleapis.com`, `iam.googleapis.com`, and `storage.googleapis.com` are `ENABLED`.
   - **1.2 Builder & Runner Service Accounts + Project IAM Roles (3 pts)**: Verifies `codemender-slim-builder@<project_id>.iam.gserviceaccount.com` exists with `roles/artifactregistry.writer`, and `codemender-slim-runner@<project_id>.iam.gserviceaccount.com` exists with `roles/secretmanager.secretAccessor`, `roles/aiplatform.user`, `roles/logging.logWriter`, `roles/logging.viewer`, and `roles/run.developer`.

2. **Step 2 — Secret Manager (`wiz-mcp-config`) Provisioned (5 pts)**
   - **2.1 Secret Manager (`wiz-mcp-config`) & Payload Schema (5 pts)**: Verifies Secret Manager secret `wiz-mcp-config` exists with an enabled version containing valid JSON with non-empty `client_id`, `client_secret`, `datacenter`, and `mcp_url` (without exposing secret values or making live Wiz API calls).

3. **Step 3 — Artifact Registry, Scan Artifacts Bucket & Cloud Run Worker Job (5 pts)**
   - **3.1 Artifact Registry (`wiz-codemender-images`) & Scan Artifacts Bucket (`<project_id>-codemender-artifacts`) (2 pts)**: Verifies Docker repository `wiz-codemender-images` exists in Artifact Registry, and GCS bucket `<project_id>-codemender-artifacts` exists in `<project_id>` with uniform bucket-level access, a 1-day `Delete` lifecycle rule, and `roles/storage.objectUser` for `codemender-slim-runner`.
   - **3.2 Cloud Run v2 Worker Job (`wiz-codemender-slim`) (3 pts)**: Verifies Cloud Run v2 Job `wiz-codemender-slim` is provisioned running as `codemender-slim-runner` with container image URI, resource limits (`2` vCPU, `4Gi` RAM, `1800s` timeout), and required environment variables (`CM_DISABLE_SANDBOX=true`, `WIZ_SECRET_NAME`, `PROJECT_ID`, `SCAN_ARTIFACTS_BUCKET`).

4. **Step 4 — GitHub Actions Workload Identity Federation (WIF) (5 pts)**
   - **4.1 WIF Pool (`codemender-pool`) & GitHub OIDC Provider (`github-provider`) (2 pts)**: Verifies global Workload Identity Pool `codemender-pool` and OIDC Provider `github-provider` are `ACTIVE` with `issuerUri == "https://token.actions.githubusercontent.com"`, attribute mappings (`google.subject`, `attribute.actor`, `attribute.repository`, `attribute.repository_owner`), and attribute condition.
   - **4.2 Separate Builder & Runner WIF Service Account Impersonation Bindings (3 pts)**: Verifies `roles/iam.workloadIdentityUser` is granted on `codemender-slim-builder` (via `attribute.repository_owner/<owner>`) and on `codemender-slim-runner` (via `attribute.repository/<owner>/<repo>` or `attribute.repository_owner/<owner>`).

#### `goal-2-wiz-resources` — **Goal 2: Wiz Configuration, MCP & Posture Issues (40 Points Total — 5 Checks)**
Extracts the student's Wiz `client_id`, `client_secret`, `datacenter`, and `mcp_url` directly from Secret Manager (`wiz-mcp-config`), dynamically resolves the student's LDAP prefix (case-insensitive, with zero hardcoded names), and validates all required Wiz resources, live MCP GitHub repository retrieval, and Posture Issues in the Wiz tenant.

> **Required custom scopes on the student's Wiz MCP Integration service account** (in addition to default MCP read scopes such as `read:resources`):
> - `read:posture_issue_policies` (query custom Posture Policies via `postureIssuePolicies`)
> - `read:posture_issues` (query `postureIssues` **and** required by Wiz RBAC for Posture-Issue-triggered workflows to appear in `automationWorkflows`)
> - `read:automation_workflows` (query `automationWorkflows`)

1. **Step 1 — Wiz MCP Integration Deployment & Live GitHub Repo Context (10 pts)**
   - **1.1 MCP Wiz Integration Deployment Starting with `<ldap>` (5 pts)**: Exchanges the Secret Manager `wiz-mcp-config` credentials for a Wiz OAuth token (`https://auth.<tenant_env>.wiz.io/oauth/token`) and confirms an active `WIZ_MCP` integration deployment whose name begins with `<ldap>` (case-insensitive, e.g., `<ldap>-wiz-cm-mcp-server-integration` or `<ldap>-mcp-integration`), reporting any missing recommended scopes in evidence.
   - **1.2 Live Wiz MCP Authentication & Target GitHub Repo Context Retrieval (5 pts)**: Dynamically resolves the student's target GitHub owner/repository from their WIF configuration (or git remote, zero hardcoded names), authenticates to Wiz MCP (`initialize`), and queries `list_cloud_resources` plus Wiz finding tools (`list_vulnerability_findings`, `list_sast_findings`, `list_secret_findings`) to confirm repository onboarding and sample vulnerability data can be retrieved live from Wiz.

2. **Step 2 — Wiz Custom Posture Policy (10 pts)**
   - **2.1 Custom Wiz Posture Policy Beginning with `<ldap>` (10 pts)**: Queries `postureIssuePolicies` (requires `read:posture_issue_policies`) to verify a user-created custom Posture Policy (`creatorType == "USER"`) whose name begins with `<ldap>` (case-insensitive, e.g., `<ldap>-Posture Policy Vulnerabilities`).

3. **Step 3 — Wiz Automation Workflow (10 pts)**
   - **3.1 Automation Workflow Starting with `<ldap>` (10 pts)**: Queries `automationWorkflows` via Wiz GraphQL (requires `read:automation_workflows` — plus `read:posture_issues` for Posture-Issue-triggered workflows — and the workflow scoped to **All Projects**) using LDAP search with paginated unfiltered fallback to verify a workflow exists whose name begins with `<ldap>` (case-insensitive, e.g., `<ldap>-Green Agent CodeMender Posture Workflow v2`).

4. **Step 4 — Posture Issue for Student's Posture Policy (10 pts)**
   - **4.1 Posture Issue Linked to `<ldap>*` Posture Policy (10 pts)**: Queries `postureIssues` (requires `read:posture_issues`) across all statuses (`OPEN`, `IN_PROGRESS`, `RESOLVED`) — with a non-blocking `policy.issueAnalytics.issueCount > 0` fallback when `read:posture_issues` is absent — to verify at least one Posture Issue exists for the student's `<ldap>*` Posture Policy.

#### `goal-3-target-repo-remediation` — **Goal 3: Target Repository Remediation Workflow, Issue & Pull Request (40 Points Total — 4 Checks)**
Automatically resolves the student's target GitHub repository (`<owner>/<repo>`) from their Goal 2 Wiz Posture Issues (preferring `OPEN`/`IN_PROGRESS` and most recent issues whose repo has `codemender.yml`, with WIF binding fallback and optional `--target-repo` override — no manual prompt required) and dynamically fetches the student's custom Wiz Posture Policy names (`<ldap>*`) to validate the end-to-end GitHub remediation pipeline (authenticating via `GITHUB_TOKEN`, `GH_TOKEN`, or `gh auth token` to support private target repositories).

1. **Step 1 — CodeMender Workflow Definition (`codemender.yml`) (10 pts)**
   - **1.1 GitHub Action `CodeMender Security Suite (Slim)` Defined in `codemender.yml` (10 pts)**: Verifies `.github/workflows/codemender.yml` exists on the target repository and is registered as an active GitHub Actions workflow named `CodeMender Security Suite (Slim)`.

2. **Step 2 — Successful Action Run for Wiz Posture Policy (10 pts)**
   - **2.1 Successful Action Run Beginning with Student's Wiz Posture Policy Name (10 pts)**: Queries workflow runs for `CodeMender Security Suite (Slim)` and verifies at least one completed run (`conclusion == "success"`) whose `display_title` begins with one of the student's custom Wiz Posture Policy names and has at least one succeeded job.

3. **Step 3 — GitHub Issue Created for Wiz Posture Policy (10 pts)**
   - **3.1 GitHub Issue Created for Wiz Posture Policy / Remediation Action (10 pts)**: Queries repository issues across both `open` and `closed` states (excluding PRs) to confirm at least one GitHub Issue exists whose title begins with one of the student's custom Wiz Posture Policy names.

4. **Step 4 — Pull Request Created from Remediation Issue (10 pts)**
   - **4.1 Pull Request Created as a Result of the Remediation Issue (10 pts)**: Queries repository pull requests across `open`, `closed`, and `merged` states to confirm at least one CodeMender remediation PR exists linked to a matched Posture-Policy Issue from Step 3 (via closing keywords such as `Closes #<N>` / `Fixes #<N>` / `Resolves #<N>`, CodeMender issue references, issue timeline cross-references, or — if a subsequent `scan` run updated the aggregated draft PR body — correlation of a `codemender/` + `codemender-batch-metadata` PR with the matched Posture-Policy workflow run window or Green Agent remediation metadata).

---

## Cryptographic Anti-Cheat Attestation

To prevent students from sharing or editing goal reports:
1. The verification script constructs a deterministic **Canonical Assessment JSON Payload** (`lab-assessment/v2`) containing the student's authenticated GCP identity (`oauth2.googleapis.com/tokeninfo`), project ID/number, `lab_id` (`lab_2`), `goal_id`, `goal_number`, a unique UUIDv4 `submission_id` (`nonce`), timestamp, `step_breakdown`, and every check's detailed evidence, and computes its `SHA-256` digest (`payload_sha256`).
2. Using the student's live GCP credentials, the script dynamically resolves an active project service account (`codemender-slim-runner@...`, `codemender-slim-builder@...`, or any active `@<project_id>.iam.gserviceaccount.com`) and calls the **Google Cloud IAM Credentials API** (`:generateIdToken`) with a custom `audience` (`aud`) claim:
   ```text
   https://lab-assessor.assessment/v1?project=<project_id>&principal=<principal_email>&student=<student_id>&goal=<goal_id>&lab=lab_2&signer=<sa_email>&score=<earned>/<max>&sha256=<payload_sha256>&ts=<unix_timestamp>&nonce=<submission_id>
   ```
3. Google's IAM infrastructure mints an **asymmetric `RS256` OIDC JWT signed by Google's private key** (`iss: https://accounts.google.com`).

---

## How to Run the Verification

### Step 0: Check Remembered Configuration & Resolve Next Unvalidated Goal
1. **Ask for Cohort Key & Web Assessor URL on First Run & Remember Them**:
   - Inspect `.agents/skills/verify-deployment/.assessment_state.json`.
   - If `enrollment_key` or `submit_url` is not yet stored in `.assessment_state.json` (and environment variables `ASSESSOR_ENROLLMENT_KEY` / `WEB_ASSESSOR_URL` are not set), **ask the student in chat upfront for both**:
     > *"Before we proceed with grading, please provide the **Web Assessor URL** (e.g., `https://<waa-host>`) and your **Cohort Enrollment Key** so I can evaluate your progress and submit your verified grade."*
   - Once provided, pass `--submit-url "<WAA_URL>" --enrollment-key "<COHORT_KEY>"` on that first invocation.
   - `verify_environment.py` automatically normalizes `submit_url` (appending `/api/v1/submissions` if omitted) and persists both `submit_url` and `enrollment_key` into `.agents/skills/verify-deployment/.assessment_state.json`, reusing them on all subsequent invocations without prompting the student again.
2. **Determine Which Goal to Assess (Sequential Progression Rule)**:
   - **Never re-run validation for an already completed goal** unless the student explicitly requests to re-validate that specific goal (in which case pass `--goal <goal_id> --force`).
   - Once a goal has been validated, evaluate **only the next unvalidated goal** upon the student's request (or omit `--goal` so `verify_environment.py` automatically selects the next uncompleted goal in sequence).

### Step 1: Execute the Goal Verification Script

#### First Run (Providing Web Assessor URL & Cohort Key):
```bash
python3 .agents/skills/verify-deployment/scripts/verify_environment.py \
  --submit-url "<WEB_ASSESSOR_URL>" \
  --enrollment-key "<COHORT_ENROLLMENT_KEY>"
```
*(Optionally append `--goal <goal_id>` if the student asked to grade a specific goal, e.g. `--goal goal-1-environment-setup`.)*

#### Subsequent Runs (Automatically Reusing Remembered Configuration):
To verify the next uncompleted goal (no prompts needed):
```bash
python3 .agents/skills/verify-deployment/scripts/verify_environment.py
```

To explicitly verify a specific goal:
```bash
python3 .agents/skills/verify-deployment/scripts/verify_environment.py \
  --goal goal-1-environment-setup
```

Optional flags:
- `--goal <GOAL_ID>` (or short alias `1`, `goal-1`, `setup`, `2`, `goal-2`, `wiz`, `3`, `goal-3`, `remediation`, `github`, `pr`): Goal identifier (`goal-1-environment-setup`, `goal-2-wiz-resources`, `goal-3-target-repo-remediation`). If omitted, automatically selects the next uncompleted goal.
- `--student-ldap <LDAP>`: Optional override for student LDAP prefix (auto-detected from Wiz token email and GCP identity if omitted).
- `--target-repo <OWNER/REPO>`: Optional override for the target application GitHub repository in Goal 3 (auto-discovered from Goal 2 Wiz Posture Issues if omitted).
- `--force`: Re-run validation for a goal even if it is already marked as completed in `.assessment_state.json`.
- `--list-goals`: Print all registered goals, their completion status, and their steps as JSON and exit.
- `--project-id <GCP_PROJECT_ID>`: Explicitly specify the GCP project ID (auto-detected or loaded from `.assessment_state.json` if omitted).
- `--student-id <STUDENT_EMAIL_OR_ID>`: Student identifier/email to bind inside the signed JWT and canonical payload (remembered in `.assessment_state.json`).
- `--submit-url <WEB_ASSESSOR_API_URL>`: Directly submit the generated goal report to the Web Assessor endpoint (remembered in `.assessment_state.json`).
- `--enrollment-key <COHORT_KEY>`: Cohort enrollment passcode required when pushing to `--submit-url` (remembered in `.assessment_state.json`, never committed to Git).
- `--output <FILE_PATH>`: Output Markdown path (defaults to `assessment_report_<goal_id>.md` in the repository root).

### Step 2: Verify the Cryptographic Signature Locally (Optional Sanity Check)
After generating the goal report, verify the cryptographic attestation and payload integrity by running:

```bash
python3 .agents/skills/verify-deployment/scripts/verify_report_signature.py assessment_report_goal-1-environment-setup.md
```

### Step 3: Present Results to the Student
Summarize the student's score across the goal's steps, confirm whether the goal report was accepted by the Web Assessor (when `--submit-url` was used), highlight any failing checks with actionable remediation steps, and provide a clickable link to the generated `assessment_report_<goal_id>.md` file.
