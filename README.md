# Project 35: Container Image Security Pipeline

Automated DevSecOps pipeline that builds container images, scans them with Trivy against a configurable severity policy, pushes approved images to a local private registry, and enforces registry-only deployments on Kubernetes using admission control.

## Pipeline Flow
`Source Code -> Docker Build -> Trivy Scan -> Policy Gate -> Approved Registry -> Kubernetes (Admission Control)`

## Project Structure
- `app/`: Sample Flask application with `Dockerfile.clean` and `Dockerfile.vulnerable`
- `ansible/`: Automation roles (`build`, `scan`, `approve`, `registry`, `deploy`) and master playbook (`site.yml`)
- `k8s/`: Kubernetes Deployment, Service, Namespace, and Admission Policy manifests
- `reports/`: Trivy scan outputs (JSON/table) and approval audit logs
- `docs/`: PRD, architecture diagrams, and test verification screenshots
