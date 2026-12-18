# Project 35: Container Image Security Pipeline

Automated DevSecOps pipeline that builds container images, scans them with Trivy against a configurable severity policy, gates promotion on fixable `CRITICAL`/`HIGH` vulnerabilities, pushes approved images to a local private registry (`localhost:5000`), and enforces registry-only deployments on Kubernetes using admission control.

## Pipeline Flow
`Source Code -> Docker Build -> Trivy Scan -> Policy Gate -> Approved Registry -> Kubernetes (Admission Control)`

## Project Structure
- `app/`: Sample Flask application with `Dockerfile.clean` and `Dockerfile.vulnerable`
- `ansible/`: Automation roles (`build`, `scan`, `approve`, `registry`, `deploy`), `inventory/hosts.ini`, `group_vars/all.yml`, and master playbook (`site.yml`)
- `k8s/`: Kubernetes Deployment, Service, Namespace, and Admission Policy manifests
- `reports/`: Trivy scan outputs (JSON/table) and `approval_log.csv` audit trail
- `dashboard/`: Read-only Flask web dashboard for `reports/approval_log.csv` (runs on port `8080`)
- `docs/`: PRD, architecture diagrams, and test verification screenshots

---

## Ubuntu Setup Guide (From Scratch)

### 1. Install Prerequisites on Ubuntu (22.04 / 24.04)

Update package lists and install base tools (`git`, `curl`, `gnupg`, `lsb-release`, `python3`):
```bash
sudo apt-get update
sudo apt-get install -y git curl gnupg lsb-release apt-transport-https ca-certificates python3
```

#### Docker Engine
```bash
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker "$USER"
newgrp docker
```

#### Trivy
```bash
curl -sfL https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | \
  sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update
sudo apt-get install -y trivy
```

#### Ansible
```bash
sudo apt-get update
sudo apt-get install -y ansible
```

#### kubectl
```bash
KUBECTL_VERSION=$(curl -L -s https://dl.k8s.io/release/stable.txt)
curl -LO "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl"
sudo install -o root -g root -m 0755 kubectl /usr/local/bin/kubectl
rm -f kubectl
```

#### Minikube (or Kind)
Option A — **Minikube**:
```bash
curl -LO https://storage.googleapis.com/minikube/releases/latest/minikube-linux-amd64
sudo install minikube-linux-amd64 /usr/local/bin/minikube
rm -f minikube-linux-amd64
minikube start --driver=docker --insecure-registry="localhost:5000"
```

Option B — **Kind**:
```bash
curl -Lo ./kind https://kind.sigs.k8s.io/dl/latest/kind-linux-amd64
chmod +x ./kind
sudo mv ./kind /usr/local/bin/kind
kind create cluster
```

Verify installed tools:
```bash
git --version && docker --version && trivy --version && ansible --version && kubectl version --client
```

---

### 2. Clone the Repository
```bash
git clone <your-repo-url> container-security-pipeline
cd container-security-pipeline
```

---

### 3. Configure Registry Credentials (No Plaintext Secrets)

By default, `registry_auth_enabled` is `false` in `ansible/group_vars/all.yml` for quick local runs. To enable htpasswd authentication on the local `registry:2` container, supply credentials via **Ansible Vault** or **environment variables** (never commit plaintext secrets).

#### Option A: Ansible Vault (Recommended)
Create an encrypted vault file at `ansible/group_vars/vault.yml`:
```bash
ansible-vault create ansible/group_vars/vault.yml
```
Add:
```yaml
vault_registry_username: "pipeline-user"
vault_registry_password: "your-strong-password"
```
Enable auth when running Ansible with `-e registry_auth_enabled=true --ask-vault-pass`.

#### Option B: Environment Variables
```bash
export REGISTRY_USERNAME="pipeline-user"
export REGISTRY_PASSWORD="your-strong-password"
```
Then pass `-e registry_auth_enabled=true` to `ansible-playbook`.

---

### 4. Running the Pipeline

#### Run the Full Pipeline
```bash
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml
```
(If using Ansible Vault, append `--ask-vault-pass`.)

#### Run Individual Stages with Tags
1. **Build** (defaults to `app/Dockerfile.clean`, tagged with short Git commit hash):
   ```bash
   ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml --tags build
   ```
2. **Scan** (generates JSON and table reports in `reports/` and applies `.trivyignore`):
   ```bash
   ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml --tags scan
   ```
3. **Registry** (ensures `registry:2` is running on `localhost:5000`):
   ```bash
   ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml --tags registry
   ```
4. **Approve & Push** (parses Trivy JSON, logs to `reports/approval_log.csv`, fails on fixable `CRITICAL`/`HIGH`, or tags & pushes to `localhost:5000`):
   ```bash
   ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml --tags approve
   ```

#### Test Policy Gate Rejection (`Dockerfile.vulnerable`)
```bash
ansible-playbook -i ansible/inventory/hosts.ini ansible/site.yml \
  --tags build,scan,approve \
  -e dockerfile_name=Dockerfile.vulnerable
```
This builds the vulnerable image, saves its Trivy reports in `reports/`, logs `REJECTED` in `reports/approval_log.csv`, and halts before pushing to `localhost:5000`.

---

### 5. Inspecting Outputs
- **Trivy Reports**: `reports/trivy-<image_name>-<git_short_hash>.json` and `reports/trivy-<image_name>-<git_short_hash>.txt`
- **Approval Audit Log**: `reports/approval_log.csv` (columns: `image,tag_digest,timestamp,result,severity_counts`)
- **Accepted Risks**: Configured in `.trivyignore` (with `# Reason:` comments for each entry)

---

## Dashboard

A lightweight, read-only web dashboard (`dashboard/`) displays the latest policy gate decision (**Accepted** or **Rejected**), summary counts, and scan history from `reports/approval_log.csv` in IST, auto-refreshing every 5 seconds.

### Run Locally on Ubuntu (Port 8080)
```bash
sudo apt-get update && sudo apt-get install -y python3-venv
python3 -m venv dashboard/.venv
source dashboard/.venv/bin/activate
pip install -r dashboard/requirements.txt
python3 dashboard/app.py
```

Open **http://localhost:8080** in your browser (port `8080` is used so it does not conflict with the private registry or demo app on port `5000`).
