# Viva & Technical Interview Q&A

### 1. What is a "shift-left" DevSecOps pipeline, and how does this project implement it?
**Answer:** Shift-left security moves vulnerability detection earlier in the software delivery lifecycle—before deployment. In this project, every image is scanned locally with Trivy immediately after `docker build` (`scan` role) and evaluated by an automated policy gate (`approve` role) before it is ever allowed into the private registry (`localhost:5000`) or Kubernetes cluster.

### 2. Why do we tag images with the short Git commit hash instead of `latest`?
**Answer:** `latest` is mutable and gives no guarantee about what source code is inside a container. Tagging with `git rev-parse --short HEAD` (e.g., `container-security-demo:679848b`) provides 1-to-1 traceability to a Git commit, immutable audit records in `reports/approval_log.csv`, and deterministic rollbacks.

### 3. Why does the `build` role attach `dockerfile` and `git.commit` labels to the image?
**Answer:** On the same Git commit, a user might switch between `Dockerfile.clean` and `Dockerfile.vulnerable`. Inspecting the `dockerfile` label via `docker image inspect` lets the `build` role detect when the Dockerfile changed and rebuild, while staying idempotent (`changed=0`) when both commit and Dockerfile match.

### 4. What is the difference between `Dockerfile.clean` and `Dockerfile.vulnerable` in `app/`?
**Answer:** Both run the exact same Flask/Gunicorn application (`app.py`, `Flask==3.1.0`, `gunicorn==23.0.0`), but `Dockerfile.clean` uses `python:3.12-alpine` whereas `Dockerfile.vulnerable` uses `python:3.7-buster` (EOL Python 3.7 on Debian 10 Buster), which introduces numerous `HIGH` and `CRITICAL` OS/runtime CVEs to demonstrate the policy gate rejecting an image.

### 5. Why does the `approve` role fail only on *fixable* `CRITICAL` and `HIGH` vulnerabilities?
**Answer:** Unfixed vulnerabilities (`FixedVersion` is empty) have no upstream patch available yet; blocking builds on them can halt delivery without an actionable remediation. Filtering on `(v.get("FixedVersion") or "").strip()` enforces strict remediation for actionable `CRITICAL`/`HIGH` CVEs while keeping the policy practical. (This can also be tuned via `trivy_ignore_unfixed`.)

### 6. Why does the `scan` role run Trivy with default exit code `0` instead of `--exit-code 1`?
**Answer:** Separating scanning (`scan`) from policy enforcement (`approve`) ensures that both the JSON and human-readable table reports are always generated and saved in `reports/` even for failing images, and allows `approve` to record the `REJECTED` decision in `reports/approval_log.csv` before halting the playbook.

### 7. How does `.trivyignore` work, and what governance should surround it?
**Answer:** `.trivyignore` lists specific CVE IDs that Trivy should exclude from scan results (passed via `--ignorefile`). Every entry in `.trivyignore` must include `# Reason:`, `# Owner:`, and `# Review by:` comments so accepted risks are auditable, justified (e.g., false positive or unreachable code path), and periodically re-evaluated.

### 8. Why save both JSON and table reports from Trivy?
**Answer:** The JSON report (`trivy-<image>-<tag>.json`) is machine-readable and parsed deterministically by `evaluate_trivy.py` for severity counts, fixable status, and image digest. The table report (`trivy-<image>-<tag>.txt`) is human-readable for quick developer triage and audit review.

### 9. How does Ansible idempotency work in this project?
**Answer:** Running a playbook multiple times without underlying changes yields `changed=0`. We enforce this via: `docker image inspect` label checks before `docker build`; `changed_when: false` on read-only commands (`git rev-parse`, `trivy image`); `docker inspect` state checks before `docker run`/`start`; duplicate-entry checks in `evaluate_trivy.py` before appending to `approval_log.csv`; and image ID comparison before `docker tag`.

### 10. How are Ansible tags (`build`, `scan`, `registry`, `approve`) useful?
**Answer:** Tags allow operators and CI/CD runners to execute individual stages independently (e.g., `--tags scan` to re-scan after updating `.trivyignore`, or `--tags registry` to bootstrap `localhost:5000`) without re-running the entire pipeline.

### 11. How does the `registry` role handle credentials without storing plaintext secrets?
**Answer:** `ansible/group_vars/all.yml` reads `registry_username` and `registry_password` from Ansible Vault variables (`vault_registry_username`, `vault_registry_password`) or environment variables (`REGISTRY_USERNAME`, `REGISTRY_PASSWORD`). Tasks handling secrets set `no_log: true`, and `docker login` uses `--password-stdin` so passwords never appear in `ps` output or logs.

### 12. What is Docker Registry v2 (`registry:2`), and how do we verify it is healthy?
**Answer:** `registry:2` is the official OCI/Docker Distribution registry image. The `registry` role runs it on port `5000` backed by a persistent volume (`local-registry-data`) and polls `http://localhost:5000/v2/` via `ansible.builtin.uri` (expecting HTTP `200`, or `401` when `htpasswd` auth is enabled) before allowing `docker push`.

### 13. What happens if you run `approve` standalone (`--tags approve`) without `build` in the same run?
**Answer:** Both `scan` and `approve` resolve `image_tag` from `git rev-parse --short HEAD` if `image_tag` is not already defined as a fact, and `approve` verifies `reports/trivy-<image>-<tag>.json` exists before parsing it—failing fast with instructions to run `--tags scan` if missing.

### 14. Why was `evaluate_trivy.py` placed in `ansible/roles/approve/files/` instead of inline in YAML?
**Answer:** Complex Python logic inside YAML folded scalars (`>-`) is fragile because YAML folds newlines into spaces, which can break Python indentation. A dedicated script in `files/` is cleanly testable, readable, and immune to YAML/Jinja2 escaping issues.

### 15. How does Kubernetes Admission Control complement the `approve` gate?
**Answer:** The `approve` gate protects the registry (only `APPROVED` images are pushed to `localhost:5000`), while Kubernetes Admission Control (e.g., `ValidatingAdmissionPolicy`, Kyverno, or OPA Gatekeeper) protects the cluster at runtime—blocking any Pod whose image does not originate from `localhost:5000`, even if someone bypasses Ansible and runs `kubectl apply` directly.

### 16. How would you extend this pipeline for a production CI/CD environment?
**Answer:** Replace `localhost:5000` with a TLS-backed enterprise registry (e.g., Harbor, GAR, ECR), add SBOM generation (`trivy image --format cyclonedx`) and image signing with Cosign/Sigstore, verify signatures in Kubernetes Admission Control, and trigger the Ansible/CI pipeline on Git pull requests and merges.
