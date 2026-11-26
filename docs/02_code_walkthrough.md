# Code Walkthrough

This guide walks through every file currently implemented in `app/`, `.trivyignore`, and `ansible/`.

---

## 1. Sample Application (`app/`)

### `app/app.py`
A minimal Flask web service exposing two JSON endpoints:
- `GET /` (lines 5–7): Returns `{"service": "container-security-demo", "status": "healthy"}`.
- `GET /health` (lines 9–11): Returns `{"status": "ok"}` with HTTP `200` for Kubernetes liveness/readiness probes.
- Lines 13–14: Local dev entrypoint binding `0.0.0.0:5000`.

### `app/requirements.txt`
Pins `Flask==3.1.0` and `gunicorn==23.0.0` so builds are deterministic.

### `app/Dockerfile.clean` vs `app/Dockerfile.vulnerable`

| Aspect | `app/Dockerfile.clean` | `app/Dockerfile.vulnerable` |
| :--- | :--- | :--- |
| **Base Image** | `python:3.12-alpine` (minimal, actively patched) | `python:3.7-buster` (End-of-Life Python 3.7 + Debian 10 Buster) |
| **Purpose** | Default candidate image (`dockerfile_name: Dockerfile.clean`) | Demonstrates Policy Gate `REJECTED` behavior |
| **Build Steps** | `WORKDIR /app` -> `COPY requirements.txt .` -> `RUN pip install --no-cache-dir -r requirements.txt` -> `COPY app.py .` -> `EXPOSE 5000` -> `CMD ["gunicorn", "-b", "0.0.0.0:5000", "app:app"]` | Identical app layers, isolating base-image CVEs as the variable |

---

## 2. Inventory, Global Variables & Ignore Policy

### `ansible/inventory/hosts.ini`
```ini
[local]
localhost ansible_connection=local ansible_python_interpreter=/usr/bin/python3
```
- `ansible_connection=local`: Executes tasks directly on the Ubuntu host without SSH.
- `ansible_python_interpreter=/usr/bin/python3`: Ensures Ansible uses Ubuntu's system Python 3.

### `ansible/group_vars/all.yml`
- **Paths (lines 4–6)**:
  - `project_root: "{{ playbook_dir | dirname }}"` — resolves to the repo root when `site.yml` lives in `ansible/`.
  - `app_dir` and `reports_dir` — derived from `project_root`.
- **Build settings (lines 9–11)**:
  - `image_name: "container-security-demo"`
  - `dockerfile_name: "Dockerfile.clean"`
  - `force_rebuild: false`
- **Scan settings (lines 14–17)**:
  - `trivy_ignore_file: "{{ project_root }}/.trivyignore"`
  - `trivy_severity: "HIGH,CRITICAL"`
  - `trivy_scanners: "vuln"`
  - `trivy_ignore_unfixed: false`
- **Registry settings (lines 20–27)**:
  - `registry_host: "localhost:5000"`, `registry_container_name: "local-registry"`, `registry_image: "registry:2"`, `registry_port: 5000`, `registry_data_volume: "local-registry-data"`.
  - `registry_auth_enabled: false`
  - `registry_username` / `registry_password`: Use Jinja2 `default(lookup('env', ...), true)` to read from Ansible Vault (`vault_registry_*`) first, falling back to environment variables (`REGISTRY_USERNAME`, `REGISTRY_PASSWORD`). The second argument `true` treats empty strings as undefined.
- **Approval setting (line 30)**:
  - `approval_log_file: "{{ reports_dir }}/approval_log.csv"`

### `.trivyignore`
Located at the repo root. Each accepted CVE ID is placed on its own line, preceded by `# Reason:`, `# Owner:`, and `# Review by:` comments explaining why the risk is accepted.

---

## 3. `build` Role (`ansible/roles/build/`)

### `defaults/main.yml`
Provides standalone fallback defaults (`project_root`, `app_dir`, `image_name`, `dockerfile_name`, `force_rebuild`) if the role is invoked without `group_vars/all.yml`.

### `tasks/main.yml` (6 tasks, all tagged `build`)
1. **Get short Git commit hash**: Runs `git rev-parse --short HEAD` in `project_root` with `changed_when: false`.
2. **Set image tag and candidate image facts**: Sets `image_tag` and `candidate_image` (`container-security-demo:<hash>`).
3. **Verify target Dockerfile exists** & **Fail if target Dockerfile is missing**: Uses `ansible.builtin.stat` + `ansible.builtin.fail` for a clear error if an invalid `dockerfile_name` is passed.
4. **Inspect existing candidate image labels**: Runs `docker image inspect --format '{% raw %}{{ index .Config.Labels "dockerfile" }}{% endraw %}' {{ candidate_image }}` (`{% raw %}` prevents Jinja2 from interpreting Go template `{{ ... }}`).
5. **Build candidate Docker image tagged with short Git commit hash**: Runs `docker build` with `--label dockerfile={{ dockerfile_name }}` and `--label git.commit={{ image_tag }}`. Only executes when `force_rebuild` is true, the image doesn't exist (`rc != 0`), or the existing image's `dockerfile` label differs from `dockerfile_name`.

---

## 4. `scan` Role (`ansible/roles/scan/`)

### `defaults/main.yml`
Defines fallback defaults for `project_root`, `reports_dir`, `image_name`, `trivy_ignore_file`, `trivy_severity`, `trivy_scanners`, and `trivy_ignore_unfixed`.

### `tasks/main.yml` (8 tasks, all tagged `scan`)
1. **Get short Git commit hash when `image_tag` is not yet set** & **Set `image_tag` from Git when not already set**: Allows `--tags scan` to run standalone without running `build` in the same invocation.
2. **Set candidate image and report path facts**: Computes `candidate_image`, `trivy_json_report` (`reports/trivy-<image>-<tag>.json`), and `trivy_table_report` (`reports/trivy-<image>-<tag>.txt`).
3. **Ensure reports directory exists**: `ansible.builtin.file` with `state: directory`, `mode: "0755"`.
4. **Check if configured Trivy ignore file exists**: `ansible.builtin.stat` on `trivy_ignore_file`.
5. **Build common Trivy scan arguments**: Sets `trivy_common_args` using inline Jinja2 conditionals to append `--ignore-unfixed` (if enabled) and `--ignorefile {{ trivy_ignore_file }}` (if the file exists).
6. **Run Trivy scan and save JSON report** & **Run Trivy scan and save human-readable table report**: Runs `trivy image` with `--format json` and `--format table` (`changed_when: false`). Uses default exit code `0` so both reports are always written before the `approve` gate evaluates them.

---

## 5. `registry` Role (`ansible/roles/registry/`)

### `defaults/main.yml`
Defines `registry_host`, `registry_container_name`, `registry_image`, `registry_port`, `registry_data_volume`, `registry_auth_enabled`, `registry_auth_dir` (`/tmp/local-registry-auth`), and Vault/env credential lookups.

### `tasks/main.yml` (10 tasks, all tagged `registry`)
1. **Validate registry credentials when authentication is enabled**: Fails early with instructions if `registry_auth_enabled` is true but credentials are empty.
2. **Ensure auth directory exists**, **Check if htpasswd file already exists**, **Generate htpasswd file**: When auth is enabled and `htpasswd` doesn't exist, runs `httpd:2-alpine` `htpasswd -Bbn` using environment variables (`REG_USER`, `REG_PASS`) and `no_log: true` so secrets never appear in Ansible output or process args.
3. **Inspect local registry container state**: Checks `{{ .State.Running }}` via `docker inspect`.
4. **Start new local `registry:2` container** (without auth or with `htpasswd` auth): Runs `docker run -d` only when `registry_inspect.rc != 0`.
5. **Start existing stopped local registry container**: Runs `docker start` only if the container exists (`rc == 0`) and is stopped (`!= 'true'`).
6. **Wait for local registry API to become ready**: Uses `ansible.builtin.uri` polling `http://localhost:5000/v2/` (accepting `200` or `401` when auth is enabled) with `retries: 10, delay: 1`.
7. **Log in to local registry when credentials are configured**: Uses `docker login ... --password-stdin` with `no_log: true`.

---

## 6. `approve` Role (`ansible/roles/approve/`)

### `files/evaluate_trivy.py`
A standalone Python 3 helper invoked by the `approve` role:
- `parse_report(report_path)`: Loads the Trivy JSON report, iterates over `Results[].Vulnerabilities[]`, counts total vulnerabilities per severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`), and counts **fixable** `CRITICAL`/`HIGH` vulnerabilities (where `FixedVersion` is non-empty). Extracts the image digest from `Metadata.RepoDigests[0]` (falling back to `ArtifactID`). Sets `result` to `REJECTED` if `fixable["CRITICAL"] + fixable["HIGH"] > 0`, otherwise `APPROVED`.
- `append_log(...)`: Creates `reports/approval_log.csv` with header `image,tag_digest,timestamp,result,severity_counts` if missing, and appends a new row only if an identical `(image, tag_digest, result, severity_counts)` entry is not already present (ensuring idempotency).

### `tasks/main.yml` (13 tasks, all tagged `approve`)
1. Resolves `image_tag`, `candidate_image`, `registry_image_ref`, `trivy_json_report`, and `trivy_table_report` (supporting standalone `--tags approve`).
2. Verifies `trivy_json_report` exists via `ansible.builtin.stat` (fails with a helpful message if missing).
3. Ensures `reports/` exists and runs `evaluate_trivy.py`, parsing its JSON output via `from_json` into `trivy_eval` and setting `changed_when` from `log_changed`.
4. **Fail playbook when image is `REJECTED`**: Halts with `ansible.builtin.fail` displaying fixable counts, report paths, and `approval_log.csv` path—never tagging or pushing.
5. **Inspect source and registry target image IDs** & **Tag approved image for local registry**: Compares `{{ .Id }}` of `candidate_image` and `registry_image_ref`, running `docker tag` only if missing or different.
6. **Push approved image to local registry**: Runs `docker push {{ registry_image_ref }}` with `changed_when: "'Pushed' in docker_push_cmd.stdout"`.
