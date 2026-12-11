# `setup.sh` Architecture & Section Guide

This document provides a section-by-section reference for [`setup.sh`](../setup.sh), the idempotent interactive/CLI provisioner that mirrors the `infra/consumer` and `infra/host` Terraform stacks for **CodeMender Slim**.

---

## 1. Initialization, Helpers & CLI Parsing (`Lines 1–304`)
- **Logging & Cleanup Trap (`L15–L65`)**: Configures terminal colors, step counters (`next_step`), and an `EXIT`/`INT`/`TERM` trap that unsets `WIZ_CLIENT_SECRET` variables from memory and deletes any temporary GCS lifecycle JSON files.
- **Defaults & Environment Variables (`L67–L104`)**: Defines default resource names (`wiz-codemender-slim`, `codemender-slim-runner`, `codemender-slim-builder`, `wiz-mcp-config`, `wiz-codemender-images`, `codemender-pool`, `github-provider`).
- **Usage & Argument Parsing (`L106–L304`)**: Parses all CLI flags (`--collapsed`, `--builder`, `--project`, `--region`, `--image`, `--github-owner`, `--github-repo`, `--wif`, `--dry-run`, `-y`, etc.) and validates mode combinations (for example, `--collapsed` enables both builder and consumer provisioning with distinct builder/runner service accounts).

---

## 2. Shared WIF Helper (`ensure_wif_pool_provider`, `Lines 305–366`)
- Idempotently creates or reuses the global Workload Identity Pool (`codemender-pool`) and GitHub OIDC Provider (`github-provider`, issuer `https://token.actions.githubusercontent.com`) with attribute mappings (`google.subject`, `attribute.actor`, `attribute.repository`, `attribute.repository_owner`) and CEL `attribute-condition` (defaulting to `assertion.repository_owner == '<GITHUB_OWNER>'`).
- Cached after the first call so `--collapsed` mode shares one pool/provider between builder and runner service accounts.

---

## 3. Step 1: Pre-flight Verification & Authentication (`Lines 380–416`)
- Verifies `gcloud` and `python3` are installed.
- Checks `gcloud auth list` for an active account (triggering `gcloud auth login --brief` interactively if none is active).

---

## 4. Step 2: Project, Region & Image Validation (`Lines 418–520`)
- Resolves `PROJECT_ID` in priority order: `-p`/`PROJECT_ID` → active `gcloud config` → Cloud Shell (`GOOGLE_CLOUD_PROJECT` / `DEVSHELL_PROJECT_ID`) → interactive prompt.
- Verifies project access via `gcloud projects describe` and sets the active `gcloud` project.
- Resolves `REGION` (default `us-central1`) and, in consumer-only mode, prompts for `IMAGE_URI`.
- Computes derived names: `RUNNER_SA_EMAIL` and `ARTIFACTS_BUCKET` (`<PROJECT_ID>-codemender-artifacts`).

---

## 5. Optional Step: Builder / Host Resources (`Lines 522–662`)
*Runs only when `--builder` or `--collapsed` is specified (mirrors `infra/host/` Terraform).*
- Enables `artifactregistry.googleapis.com`, `iam.googleapis.com`, and `run.googleapis.com`.
- Creates or reuses Docker Artifact Registry repo (`wiz-codemender-images`).
- Creates or reuses `codemender-slim-builder` service account and grants `roles/artifactregistry.writer`.
- Ensures the WIF pool/provider exists and binds `roles/iam.workloadIdentityUser` on `codemender-slim-builder` for `attribute.repository_owner/<GITHUB_OWNER>`.
- Applies any `--pull-member` or `--public-read` (`roles/artifactregistry.reader`) grants on Artifact Registry.
- If `--builder` (host-only), prints the builder summary and exits here.

---

## 6. Step 3: Consumer GCP API Enablement (`Lines 664–700`)
- Checks enabled services and enables any missing required APIs: `run.googleapis.com`, `secretmanager.googleapis.com`, `aiplatform.googleapis.com`, `logging.googleapis.com`, `iam.googleapis.com`, and `storage.googleapis.com`.

---

## 7. Step 4: Wiz MCP Credentials & Secret Manager (`Lines 702–866`)
- Checks if Secret Manager secret `wiz-mcp-config` already exists (offering to reuse or overwrite; validates that reused secrets contain `datacenter` and `mcp_url`).
- When creating/overwriting, prompts for `client_id`, masked + confirmed `client_secret`, required `datacenter` (e.g. `us100`), and `tenant_env` (default `app`, deriving `https://mcp.<env>.wiz.io?mode=explicit`).
- Safely serializes the JSON payload with Python, writes a new version to Secret Manager, and immediately unsets the secret variables.

---

## 8. Step 5: Runner Service Account & Least-Privilege IAM (`Lines 868–907`)
- Creates or reuses `codemender-slim-runner@<PROJECT_ID>.iam.gserviceaccount.com`.
- Grants 5 project-level IAM roles: `roles/secretmanager.secretAccessor`, `roles/aiplatform.user`, `roles/logging.logWriter`, `roles/logging.viewer`, and `roles/run.developer`.

---

## 9. Step 6: Ephemeral Scan Artifacts GCS Bucket (`Lines 909–979`)
- Creates or reuses `gs://<PROJECT_ID>-codemender-artifacts` (verifying it belongs to the current project number so another project's bucket cannot collide).
- Enforces uniform bucket-level access and a **1-day `Delete` lifecycle rule**.
- Grants `roles/storage.objectUser` on the bucket to `codemender-slim-runner`.

---

## 10. Step 7: Cloud Run v2 Worker Job Provisioning (`Lines 981–1021`)
- In `--collapsed` mode, checks whether `worker:slim` already exists in Artifact Registry; if not yet published by `deploy-worker.yml`, safely skips job creation with a warning (`JOB_SKIPPED=true`).
- Otherwise creates or updates Cloud Run Job `wiz-codemender-slim` (`2` vCPU, `4Gi` RAM, `1` task, `1800s` timeout, `2` max retries, running as `codemender-slim-runner`) with env vars `CM_DISABLE_SANDBOX=true`, `WIZ_SECRET_NAME`, `PROJECT_ID`, and `SCAN_ARTIFACTS_BUCKET`.

---

## 11. Optional: Runner Workload Identity Federation Binding (`Lines 1023–1065`)
- Always enabled in `--collapsed` mode (optional prompt otherwise).
- Prompts for `--github-repo` (`owner/repo`), reuses the WIF pool/provider, and binds `roles/iam.workloadIdentityUser` on `codemender-slim-runner` to `attribute.repository/<GITHUB_REPO>` so that caller repo can trigger Cloud Run jobs without static keys.

---

## 12. Completion Summary & Next-Steps Output (`Lines 1067–1135`)
- Prints elapsed duration, a summary of all provisioned resources, a `gcloud run jobs execute` mock-scan smoke test command, the GitHub Actions repository variables (`GCP_PROJECT`, `GCP_REGION`, `WIF_PROVIDER`, `WIF_SERVICE_ACCOUNT`), and (in builder/collapsed mode) the host repo settings needed to run `deploy-worker.yml`.
