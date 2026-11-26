# Commands Cheat Sheet & Troubleshooting

## 1. Fresh Ubuntu Setup (Quick Reference)

```bash
# 1. Base tools
sudo apt-get update && sudo apt-get install -y git curl gnupg lsb-release apt-transport-https ca-certificates python3 ansible

# 2. Docker (see README.md for full GPG repo setup)
sudo usermod -aG docker "$USER" && newgrp docker

# 3. Trivy (see README.md for Aquasecurity apt repo setup)
sudo apt-get install -y trivy

# 4. Verify
git --version && docker --version && trivy --version && ansible --version
```

---

## 2. Running the Pipeline

> **Note:** Until `ansible/site.yml` is added in Phase 4 (M9), you can run all implemented roles using `ansible/site.yml` once created, or target individual roles via a playbook importing them.

### Full Pipeline
```bash
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml
```

### Individual Stages (Using Tags)
```bash
# Build candidate image (defaults to app/Dockerfile.clean)
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml --tags build

# Force rebuild of candidate image
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml --tags build -e force_rebuild=true

# Scan candidate image with Trivy (writes JSON & table to reports/)
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml --tags scan

# Start local registry:2 on localhost:5000
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml --tags registry

# Evaluate Trivy JSON report, log to approval_log.csv, and tag/push if APPROVED
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml --tags approve
```

### Testing `Dockerfile.vulnerable` (Rejection Demo)
```bash
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml \
  --tags build,scan,approve \
  -e dockerfile_name=Dockerfile.vulnerable
```

### Running with Registry Authentication
```bash
# Option A: Environment variables
export REGISTRY_USERNAME="pipeline-user"
export REGISTRY_PASSWORD="strong-password"
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml -e registry_auth_enabled=true

# Option B: Ansible Vault
ansible-vault create ansible/group_vars/vault.yml
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml -e registry_auth_enabled=true --ask-vault-pass
```

---

## 3. Inspecting Docker Images, Containers & Registry

```bash
# List local candidate and registry-tagged images
docker images | grep -E "container-security-demo|registry"

# Inspect custom labels (dockerfile and git.commit) on a candidate image
SHORT_SHA=$(git rev-parse --short HEAD)
docker image inspect --format '{{ json .Config.Labels }}' "container-security-demo:${SHORT_SHA}"

# Check local-registry container status and logs
docker ps -a --filter "name=local-registry"
docker logs local-registry --tail 50

# Query local Registry v2 API catalog and tags
curl -s http://localhost:5000/v2/_catalog
curl -s http://localhost:5000/v2/container-security-demo/tags/list
```

---

## 4. Reading Trivy Reports & Approval Audit Log

```bash
# View human-readable Trivy table report
cat reports/trivy-container-security-demo-*.txt

# Summarize fixable CRITICAL/HIGH vulnerabilities from Trivy JSON using Python
python3 -c '
import json, glob
for path in sorted(glob.glob("reports/trivy-*.json")):
    with open(path) as f:
        d = json.load(f)
    fix_crit = fix_high = 0
    for r in d.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            if (v.get("FixedVersion") or "").strip():
                if v.get("Severity") == "CRITICAL": fix_crit += 1
                if v.get("Severity") == "HIGH": fix_high += 1
    print(f"{path}: fixable CRITICAL={fix_crit}, fixable HIGH={fix_high}")
'

# View approval audit log
cat reports/approval_log.csv
```

---

## 5. Resetting State for Fresh Demos

```bash
# Remove generated Trivy reports and approval log (preserves .gitkeep)
rm -f reports/trivy-*.json reports/trivy-*.txt reports/approval_log.csv

# Stop and remove local registry container & volume
docker rm -f local-registry 2>/dev/null || true
docker volume rm local-registry-data 2>/dev/null || true
rm -rf /tmp/local-registry-auth

# Remove candidate and registry-tagged images
docker images --format '{{.Repository}}:{{.Tag}}' | grep 'container-security-demo' | xargs -r docker rmi -f
```

---

## 6. Common Errors & Fixes

| Error | Cause | Fix |
| :--- | :--- | :--- |
| `permission denied while trying to connect to the Docker daemon socket` | Current user is not in the `docker` group or shell hasn't refreshed | Run `sudo usermod -aG docker "$USER" && newgrp docker` (or log out/in). |
| `Trivy JSON report not found at reports/trivy-...json` | `approve` ran before `scan`, or `HEAD` commit changed since the last scan | Run `--tags scan` first, or pass `-e image_tag=<existing_hash>`. |
| `POLICY GATE REJECTED ... found X fixable CRITICAL and Y fixable HIGH` | Expected gate behavior when fixable `CRITICAL`/`HIGH` CVEs exist | Update base image/packages in `Dockerfile`, or document accepted risks in `.trivyignore` with `# Reason:`, then re-run `build,scan,approve`. |
| `trivy: DB download failed` / slow first scan | Trivy needs to fetch its vulnerability DB (`~/.cache/trivy`) | Ensure internet access on first run, or pass `--skip-db-update` once cached. |
| `http: server gave HTTP response to HTTPS client` when pulling/pushing `localhost:5000` | Docker/Minikube treating `localhost:5000` as HTTPS | For Minikube, start with `--insecure-registry="localhost:5000"`. Docker treats `localhost:5000` as insecure by default. |
| `Dockerfile not found at app/...` | Typo in `-e dockerfile_name=...` | Verify filename in `app/` (`Dockerfile.clean` or `Dockerfile.vulnerable`). |
| `registry_auth_enabled is true, but credentials are missing` | Neither Vault vars nor env vars are set | Export `REGISTRY_USERNAME` and `REGISTRY_PASSWORD` or pass `--ask-vault-pass` with `vault.yml`. |
