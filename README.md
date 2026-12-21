# AWS Serverless Security Detection Pipeline

**An event-driven threat detection pipeline on AWS, built with Terraform: logs land in S3, flow through SQS to a Lambda detector, and findings are stored in DynamoDB. Least-privilege IAM, encryption and failure alarms are built in throughout.**

[![Security pipeline CI](https://github.com/S18-01/AWS-Cloud-Security-Infrastructure/actions/workflows/security-pipeline.yml/badge.svg)](https://github.com/S18-01/AWS-Cloud-Security-Infrastructure/actions/workflows/security-pipeline.yml)
![AWS](https://img.shields.io/badge/AWS-Lambda%20%C2%B7%20S3%20%C2%B7%20SQS%20%C2%B7%20DynamoDB-FF9900?logo=amazonaws&logoColor=white)
![Terraform](https://img.shields.io/badge/IaC-Terraform-7B42BC?logo=terraform&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

### ▶ [Live interactive demo](https://aws-detection-pipeline.vercel.app)

Runs in your browser, no install needed.

---

[![AWS Detection Pipeline live demo](docs/screenshot.jpg)](https://aws-detection-pipeline.vercel.app)

## Architecture

```mermaid
flowchart TD
    EC2["EC2 log producer<br/>(no inbound ports, IMDSv2)"] -->|upload JSON batch| S3["S3 log bucket<br/>encrypted, private, 7-day expiry"]
    S3 -->|object-created event| SQS["SQS intake queue<br/>(SSE)"]
    SQS --> Lambda["Lambda detector"]
    Lambda -->|conditional write| DDB["DynamoDB findings"]
    Lambda --> CW["CloudWatch Logs"]
    SQS -->|after 5 failed receives| DLQ["Dead-letter queue"]
    DLQ --> Alarm["CloudWatch alarm"]
```

**Detection rule:** five or more `ssh_login_failed` events from the same source IP in one log batch produce a **MEDIUM** finding (`repeated_ssh_login_failures`, mapped to [MITRE T1110 Brute Force](https://attack.mitre.org/techniques/T1110/)).

## Engineering decisions

| Concern | How it's handled |
|---|---|
| **Duplicate delivery** | SQS is at-least-once, so finding IDs are a SHA-256 of bucket, key, rule and IP, and DynamoDB writes are conditional (`attribute_not_exists`). Redeliveries never create duplicate findings. |
| **Partial failures** | Lambda returns partial batch responses, so only the failed SQS messages are retried, not the whole batch. |
| **Poison messages** | After repeated failures, messages move to a dead-letter queue, and a CloudWatch alarm fires when it isn't empty. |
| **Untrusted input** | The handler checks the event source, bucket, `logs/` prefix and `.json` suffix, caps payloads at 1 MB, and validates the JSON shape before processing. |

## Security controls

- **Least-privilege IAM:** the producer role can only `PutObject` to the `logs/` prefix. The Lambda role can only consume its queue, read that prefix, write to one table, and log to its own log group.
- **S3:** public access blocked, plaintext (non-TLS) requests denied by bucket policy, server-side encryption, and logs expire after 7 days.
- **SQS:** managed server-side encryption, with a queue policy that only accepts events from the log bucket.
- **EC2:** zero inbound security-group rules (HTTPS egress only), IMDSv2 required, encrypted root volume.
- **State hygiene:** Terraform state and plan files are git-ignored, and the provider lockfile is committed to pin versions.

## Testing and CI

Every push runs [GitHub Actions](.github/workflows/security-pipeline.yml):

- 7 unit tests covering per-IP counting, threshold edges, ignoring successful logins, duplicate-delivery idempotency, partial batch retry, and S3 test events
- shell syntax check of the EC2 bootstrap script
- `terraform init` + `terraform validate`

## Run it

**Requirements:** Python 3.12, Terraform 1.5+, AWS CLI v2. Deploying needs an AWS account with a default VPC in `us-east-1`.

**Verify locally** (no AWS credentials needed):

```bash
python -m unittest discover -s security-pipeline -v
terraform -chdir=security-pipeline init -backend=false
terraform -chdir=security-pipeline validate
```

On Windows: `powershell -NoProfile -ExecutionPolicy Bypass -File .\Verify-Project.ps1`

**Deploy the demo** (Windows):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Deploy-Demo.ps1
```

The script shows your AWS identity and the Terraform plan, and waits for you to type `deploy`. The EC2 producer then uploads eight synthetic SSH events, and the script checks DynamoDB for the expected finding (`192.0.2.10`, five failed attempts) and prints the Lambda logs. On Linux/macOS, run `terraform -chdir=security-pipeline apply` directly.

**Clean up** to avoid charges (this deletes the demo data):

```bash
terraform -chdir=security-pipeline destroy
```

The demo uses a small EC2 instance, on-demand DynamoDB and no NAT gateway to keep costs low.

**Status:** unit tests and Terraform validation pass in CI. A full live deployment is pending: the university AWS account used so far lacks two read permissions Terraform needs during planning (`ec2:DescribeVpcAttribute`, `ssm:GetParameter`), so it stopped before creating any resources.

## Related AWS coursework (University of Maryland, ENPM 818R)

| Lab | Outcome |
|---|---|
| EKS fundamentals | Deployed NGINX on EKS, scaled from 2 to 3 replicas, verified HTTP 200 through a ClusterIP service |
| ECS on Fargate | Configured a container task definition and Fargate service |
| Blue-green deployment | ALB with two target groups and CodeDeploy using an S3-hosted AppSpec; deployment succeeded and was cleanly torn down |
| VPC, EC2 and Flow Logs | VPC networking, EC2 deployment and network log monitoring |
| CloudTrail breach investigation | Analysed CloudTrail records with IAM context to investigate a simulated breach |
| IAM enumeration | Reviewed IAM users, roles and policies for risky permissions |

```mermaid
flowchart LR
    S3["S3 AppSpec revision"] --> CD["CodeDeploy"]
    CD --> ALB["Application Load Balancer"]
    ALB --> Blue["Blue Fargate tasks"]
    ALB --> Green["Green Fargate tasks"]
```

## Project structure

```
security-pipeline/
  main.tf.json         All AWS resources (S3, SQS, Lambda, DynamoDB, IAM, EC2, alarms)
  handler.py           Lambda entry point: validation, idempotent writes, partial batch failures
  detector.py          Detection rule
  generate_logs.py     Synthetic SSH event generator
  bootstrap.sh.tftpl   EC2 user-data that uploads the log batch
  test_*.py            Unit tests
Verify-Project.ps1     Local verification (Windows)
Deploy-Demo.ps1        Guided deploy and finding check (Windows)
```

## Author

**Siddharth Muragundla**, Security Engineer
[Portfolio](https://siddharth-muragundla.vercel.app) · [LinkedIn](https://www.linkedin.com/in/siddhum) · [GitHub](https://github.com/S18-01)

## License

[MIT](LICENSE)
