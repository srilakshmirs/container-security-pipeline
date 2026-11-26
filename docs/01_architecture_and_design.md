# Architecture and Design

## 1. System Architecture Overview

**Project 35: Container Image Security Pipeline** is a local-first DevSecOps pipeline built on Ubuntu using **Docker**, **Trivy**, **Ansible**, a local **Docker Registry v2** (`localhost:5000`), and **Kubernetes** with admission control.

Its core goal is to prevent unverified or vulnerable container images from ever reaching a Kubernetes cluster:
1. Every candidate image is built deterministically from source and tagged with the **short Git commit hash** (never `latest`).
2. **Trivy** scans the candidate image and produces both machine-readable (JSON) and human-readable (table) reports, respecting documented risk acceptances in `.trivyignore`.
3. An automated **Policy Gate (`approve` role)** parses the Trivy JSON report. If any **fixable `CRITICAL` or `HIGH`** vulnerabilities exist, the pipeline halts immediately, logs `REJECTED` to `reports/approval_log.csv`, and refuses to push.
4. Only `APPROVED` images are tagged for `localhost:5000` and pushed to the local private registry.
5. Kubernetes (`k8s/` + `deploy` role) enforces **registry-only deployments** via Admission Control so pods can only pull from `localhost:5000`.

---

## 2. Pipeline Flow Diagrams

### 2.1 Passing Pipeline (`APPROVED` Flow)

```mermaid
flowchart TD
    A["Developer Commits Code (Git HEAD)"] --> B["Ansible: build role (--tags build)"]
    B -->|"docker build -t container-security-demo:<git_short_hash>"| C["Candidate Image Built"]
    C --> D["Ansible: scan role (--tags scan)"]
    D -->|"trivy image --ignorefile .trivyignore"| E["Save JSON & Table Reports in reports/"]
    E --> F["Ansible: registry role (--tags registry)"]
    F -->|"Ensure registry:2 running on localhost:5000"| G["Ansible: approve role (--tags approve)"]
    G -->|"evaluate_trivy.py: 0 fixable CRITICAL/HIGH"| H["Log APPROVED in reports/approval_log.csv"]
    H --> I["docker tag & docker push localhost:5000/container-security-demo:<git_short_hash>"]
    I --> J["Ansible: deploy role (--tags deploy)"]
    J --> K["Kubernetes Admission Control Allows Pod from localhost:5000"]
```

### 2.2 Failing Pipeline (`REJECTED` Flow)

```mermaid
flowchart TD
    A["Build with Dockerfile.vulnerable (python:3.7-buster)"] --> B["Ansible: build role (--tags build)"]
    B --> C["Candidate Image: container-security-demo:<git_short_hash>"]
    C --> D["Ansible: scan role (--tags scan)"]
    D --> E["Save JSON & Table Reports in reports/"]
    E --> F["Ansible: approve role (--tags approve)"]
    F -->|"evaluate_trivy.py: fixable CRITICAL/HIGH > 0"| G["Log REJECTED in reports/approval_log.csv"]
    G --> H["Ansible Fails Task & Halts Playbook"]
    H --> I["Image Never Tagged or Pushed to localhost:5000"]
    I --> J["Direct K8s Deploy Blocked by Admission Control"]
```

---

## 3. Data Flow Across Modules (M1–M10)

| Module / Phase | Component | Inputs | Outputs / Side Effects |
| :--- | :--- | :--- | :--- |
| **M1 (Phase 1)** | `app/`, `.gitignore`, repo layout | Flask source (`app.py`), `requirements.txt`, `Dockerfile.clean`, `Dockerfile.vulnerable` | Buildable sample microservice on port `5000` with `/health` endpoint |
| **M2 (Phase 2)** | `ansible/roles/build` | `dockerfile_name`, `image_name`, Git `HEAD` | Local image `<image_name>:<git_short_hash>` with `dockerfile` & `git.commit` labels; sets `image_tag` & `candidate_image` facts |
| **M3 (Phase 2)** | `ansible/roles/scan` | `candidate_image`, `.trivyignore`, `trivy_severity` | `reports/trivy-<image>-<tag>.json` and `reports/trivy-<image>-<tag>.txt` |
| **M4 (Phase 3)** | `ansible/roles/registry` | `registry_host`, `registry_port`, Vault/env credentials | Running `registry:2` container (`local-registry`) on `localhost:5000` with persistent volume `local-registry-data` |
| **M5 (Phase 3)** | `ansible/roles/approve` | `trivy_json_report`, `approval_log_file` | Appends row to `reports/approval_log.csv`; halts on `REJECTED`, or tags & pushes `localhost:5000/<image>:<tag>` on `APPROVED` |
| **M6 (Planned)** | `k8s/` base manifests | Approved image ref `localhost:5000/<image>:<tag>` | Namespace, Deployment, and Service manifests |
| **M7 (Planned)** | `k8s/` Admission Policy | Pod `spec.containers[].image` | Rejects pods not pulling from `localhost:5000` |
| **M8 (Planned)** | `ansible/roles/deploy` | `k8s/` manifests, `image_tag` | Applies K8s manifests idempotently and verifies rollout |
| **M9 (Planned)** | `ansible/site.yml` | Inventory `hosts.ini`, `group_vars/all.yml` | End-to-end orchestration of `build -> scan -> registry -> approve -> deploy` |
| **M10 (Planned)** | Verification & Docs | Live pipeline runs | Test screenshots in `docs/screenshots/` and final audit evidence |

---

## 4. Key Design Decisions

### 4.1 Why a Local Private Registry (`localhost:5000`)?
- **Air-gapped / reproducible**: Avoids pushing unverified or demo images to Docker Hub or external registries, eliminates rate limits, and keeps the entire feedback loop fast on a single Ubuntu machine.
- **Trust boundary**: Kubernetes Admission Control can enforce a strict allowlist (`localhost:5000/...`), guaranteeing that only images that passed the `approve` gate can run in the cluster.
- **Credential hygiene**: When `registry_auth_enabled: true`, credentials are supplied only via **Ansible Vault** (`vault_registry_username` / `vault_registry_password`) or **environment variables** (`REGISTRY_USERNAME` / `REGISTRY_PASSWORD`), never plaintext in Git.

### 4.2 Why Short Git Commit-Hash Tagging Instead of `latest`?
- **Traceability**: Every running container (`container-security-demo:679848b`) maps 1-to-1 to an exact Git commit.
- **Immutability & Rollbacks**: `latest` is mutable and silently overwrites previous builds, breaking rollbacks and making Trivy/audit logs ambiguous.
- **Cache & Gate Integrity**: Pairing `image_tag` with `reports/trivy-<image>-<tag>.json` and `reports/approval_log.csv` ensures scan results and approval decisions correspond to the exact image build.

### 4.3 How Idempotency Is Enforced
Every Ansible task is designed so re-running the playbook without changes produces `changed=0`:
- **`build` role**: Uses `docker image inspect` to check the `dockerfile` label on `{{ candidate_image }}`. `docker build` only runs if the image is missing, built from a different Dockerfile, or `force_rebuild: true`.
- **`scan` role**: `ansible.builtin.file` ensures `reports/` exists; Trivy scan commands set `changed_when: false` so re-scanning does not report spurious changes.
- **`registry` role**: Inspects `docker inspect --format '{{ .State.Running }}' local-registry` and only runs `docker run` if absent or `docker start` if stopped.
- **`approve` role**: `evaluate_trivy.py` checks `reports/approval_log.csv` for an existing matching `(image, tag_digest, result, severity_counts)` tuple before appending; `docker tag` compares source and target image IDs before tagging; `docker push` sets `changed_when: "'Pushed' in docker_push_cmd.stdout"`.

---

## 5. Documentation & Artifact Locations in `docs/`

- **Project Specification PDF**: `docs/Project 35 Container Image Security Pipeline.pdf`
- **Test Verification Screenshots**: Place all terminal, Trivy, registry, and Kubernetes verification screenshots in `docs/screenshots/`.
