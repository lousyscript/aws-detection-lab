# AWS Detection Lab

Hands-on cloud detection engineering, automated remediation, and scanner validation lab on AWS.

The project is built in stages (thin slices):
1. **Detection & Response Thin Slice:** Detect SSH opened to `0.0.0.0/0` via CloudTrail + EventBridge, alert via SNS, and auto-remediate via Lambda (dry-run → live) with a tag guardrail.
2. **Infrastructure as Code:** Codify the entire pipeline in Terraform so it can be applied and destroyed repeatably.
3. **Level 1 — Fixtures + Matrix:** Deliberately insecure Terraform fixtures tested automatically against the `mini-cspm` using `expected.json` and a `run_matrix.py` runner (`apply → scan → compare → destroy`).

**Services used:** CloudTrail, EventBridge, SNS, Lambda, EC2 Security Groups, IAM, CloudWatch Logs, S3, Terraform
**Region:** `eu-north-1` (Stockholm)

---

## Architecture

```mermaid
flowchart TD
    subgraph ThinSlice["Detection & Response Thin Slice"]
        A["👤 Open SSH 22 to 0.0.0.0/0<br/>on tagged test SG"] --> B["📹 CloudTrail<br/>AuthorizeSecurityGroupIngress"]
        B --> C{"🛡️ EventBridge Rule<br/>ssh-open-to-world<br/>port 22 + 0.0.0.0/0"}
        C -->|Match| D["📧 SNS Topic<br/>detection-lab-alerts"]
        D --> E["📬 Email Alert"]
        C -->|Match| F["⚡ Lambda<br/>ssh-open-auto-close"]
        F --> G{"🏷️ AutoRemediate=true?"}
        G -->|No| H["⏭️ Skip & log"]
        G -->|Yes| I{"🧪 DRY_RUN?"}
        I -->|true| J["📝 Log: would revoke"]
        I -->|false| K["🔒 RevokeSecurityGroupIngress"]
        K --> L["✅ CloudTrail pair:<br/>Authorize + Revoke"]
    end

    subgraph Level1["Level 1 — Fixtures + Matrix"]
        M["🧪 run_matrix.py"] --> N["terraform apply<br/>(insecure fixture)"]
        N --> O["cspm-scanner<br/>main.py"]
        O --> P["compare vs expected.json<br/>expected + forbidden"]
        P --> Q["terraform destroy"]
        Q --> R{"All fixtures PASS?"}
        R -->|Yes| S["✅ Matrix PASS"]
        R -->|No| T["❌ Show failures"]
    end

    subgraph Level2["Level 2 — IAM Attack Paths (in progress)"]
        U["🔑 Terraform: iam-passrole fixture<br/>role + policy iam:PassRole on * + user"] --> V["cspm-scanner<br/>IAM-006 HIGH"]
        V --> W["compare expected.json<br/>expect IAM-006 / forbid IAM-005"]
        W --> X["✅ iam-passrole PASS"]
    end
```

---

## 1. Baseline Security Group

Created `detection-lab-test-sg` with **empty inbound rules** and tag `AutoRemediate=true` so the Lambda guardrail can identify it as safe to remediate.

![Test Security Group baseline](screenshots/01-sg-baseline.png)

---

## 2. EventBridge Rule (with the Numeric Port Fix)

### The Trap: Type Sensitivity

Initially used strings `["22"]` for ports, which silently matched 0 events because CloudTrail records `fromPort` and `toPort` as integers (`22`).

### Working Pattern

```json
{
  "source": ["aws.ec2"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventSource": ["ec2.amazonaws.com"],
    "eventName": ["AuthorizeSecurityGroupIngress"],
    "requestParameters": {
      "ipPermissions": {
        "items": {
          "fromPort": [22],
          "toPort": [22],
          "ipRanges": {
            "items": {
              "cidrIp": ["0.0.0.0/0"]
            }
          }
        }
      }
    }
  }
}
```

![EventBridge rule ssh-open-to-world](screenshots/02-eventbridge-rule.png)

---

## 3. SNS Alert

EventBridge matched the rule when SSH 22 was opened to `0.0.0.0/0` and delivered the event payload to SNS topic `detection-lab-alerts`, which emailed the alert.

![SNS email notification](screenshots/03-sns-alert.png)

---
## 4. Lambda Auto-Close (Dry-Run → Live)

To close the loop automatically, a Python Lambda function (`ssh-open-auto-close`) is triggered by the same EventBridge rule that sends the SNS alert.

### Guardrails built into the function

1. **Tag check (`AutoRemediate=true`):** Even though the Lambda's IAM role has broad EC2 permissions (`Resource: "*"`), the code refuses to act on any Security Group that doesn't carry the tag `AutoRemediate=true`. This prevents the automation from modifying unrelated resources.
2. **Dry-run mode (`DRY_RUN=true`):** The function logs what it *would* revoke without calling `RevokeSecurityGroupIngress`. Only after verifying the log is `DRY_RUN` flipped to `false`.

### IAM Role

- **Role name:** `detection-lab-remediate-role`
- **Inline policy:** `ec2:DescribeSecurityGroups`, `ec2:RevokeSecurityGroupIngress`, and CloudWatch Logs write permissions.

### The Handler Trap (`Runtime.HandlerNotFound`)

The first test failed with `Handler 'lambda_handler' missing on module 'lambda_function'` because the code defined `def handler(event, context)` while the AWS runtime default expects `lambda_handler`.

**Fix:** rename the function to `def lambda_handler(event, context):` and click **Deploy** in the Code tab.

### Lambda Code

```python
import json
import os
import boto3

ec2 = boto3.client("ec2")

DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"
REQUIRED_TAG_KEY = "AutoRemediate"
REQUIRED_TAG_VALUE = "true"


def lambda_handler(event, context):
    detail = event.get("detail", {})
    params = detail.get("requestParameters", {}) or {}
    group_id = params.get("groupId")

    if not group_id:
        print("No groupId in event, skipping")
        return {"status": "skipped", "reason": "no groupId"}

    resp = ec2.describe_security_groups(GroupIds=[group_id])
    sg = resp["SecurityGroups"][0]
    tags = {t["Key"]: t["Value"] for t in sg.get("Tags", [])}

    if tags.get(REQUIRED_TAG_KEY) != REQUIRED_TAG_VALUE:
        print(f"SG {group_id} not tagged {REQUIRED_TAG_KEY}={REQUIRED_TAG_VALUE}, skipping")
        return {"status": "skipped", "reason": "not tagged"}

    to_revoke = []
    for perm in sg.get("IpPermissions", []):
        if perm.get("FromPort") == 22 and perm.get("ToPort") == 22:
            for ip_range in perm.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    to_revoke.append({
                        "IpProtocol": perm["IpProtocol"],
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    })

    if not to_revoke:
        print(f"SG {group_id}: no world-open SSH rule found")
        return {"status": "no_action"}

    if DRY_RUN:
        print(f"DRY RUN: would revoke on {group_id}: {json.dumps(to_revoke)}")
        return {"status": "dry_run", "would_revoke": to_revoke}

    ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=to_revoke)
    print(f"REVOKED world-open SSH on {group_id}")
    return {"status": "revoked", "group_id": group_id}
```

### Dry-Run Test

With `DRY_RUN=true`, removing and re-adding the SSH `0.0.0.0/0` rule triggered the Lambda. CloudWatch Logs showed:

```text
DRY RUN: would revoke on sg-0f36b2939879a9834: [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
```

The Security Group rule remained open — confirming the guardrail prevented premature remediation.

![Lambda dry-run log](screenshots/05-lambda-dryrun.png)

### Live Auto-Close Test

After changing `DRY_RUN` to `false` and re-triggering:

1. The Security Group inbound rule was automatically removed.
2. CloudWatch Logs showed `REVOKED world-open SSH on sg-0f36b2939879a9834`.
3. CloudTrail showed the event pair: `AuthorizeSecurityGroupIngress` (manual) followed by `RevokeSecurityGroupIngress` (Lambda).

![Security Group closed after auto-remediation](screenshots/06-terraform-sg-closed.png)

![CloudTrail Authorize and Revoke pair](screenshots/07-cloudtrail-pair.png)

![Lambda live revoke log](screenshots/08-lambda-live.png)

---

## 5. Infrastructure as Code (Terraform)

The entire manual setup was codified in `terraform/` so the lab can be deployed and destroyed repeatably.

### Files

```text
terraform/
├── provider.tf
├── variables.tf
├── main.tf
├── outputs.tf
├── terraform.tfvars
├── import.tf
└── lambda/
    └── ssh_open_auto_close.py
```

### Resources Managed

- `aws_security_group` (tagged `AutoRemediate=true`)
- `aws_sns_topic` + `aws_sns_topic_subscription`
- `aws_cloudwatch_event_rule` + 2 `aws_cloudwatch_event_target`s
- `aws_iam_role` + `aws_iam_role_policy`
- `aws_lambda_function` + `aws_lambda_permission`
- `aws_cloudwatch_log_group`

### Commands

```powershell
cd terraform
terraform init
terraform plan
terraform apply
```

Toggle dry-run:
```hcl
# terraform.tfvars
dry_run = false
```
Then `terraform apply` updates only the Lambda environment variable in place.

### Import Note

Lambda auto-created `/aws/lambda/ssh-open-auto-close` on first run. Terraform adopted it via an `import` block instead of failing with `ResourceAlreadyExistsException`.

Once imported, Terraform owns it — so `terraform destroy` deletes it cleanly. This makes the `apply → test → destroy` loop repeatable (the core design of Level 1 fixtures + matrix).

![Terraform apply output](screenshots/09-terraform-apply.png)

---

## Level 1 — Fixtures + Matrix

A fixture is a deliberately insecure Terraform config with an `expected.json` describing what `mini-cspm-scanner` must detect. `run_matrix.py` runs the full loop: `terraform apply` → scan → compare → `terraform destroy`.

### Folder layout

```text
aws-detection-lab/
├── run_matrix.py
├── fixtures/
│   └── public-sg/
│       └── expected.json
└── terraform/
    └── fixtures/
        └── public-sg/
            └── main.tf
```

### Fixtures

| Fixture | Expected finding | Forbidden (false-positive guard) |
|---|---|---|
| `public-sg` | `EC2-001` HIGH (SSH port 22 open to `0.0.0.0/0`) | `EC2-002` CRITICAL (all traffic open) |
| `all-traffic-sg` | `EC2-002` CRITICAL (all traffic open to `0.0.0.0/0` + `::/0`) | `EC2-001` HIGH (early return on `IpProtocol=-1` means port-22 check never runs) |

### Run

```powershell
python run_matrix.py fixtures/all-traffic-sg --keep
python run_matrix.py fixtures/public-sg --keep
```

![Fixture matrix all-traffic-sg PASS](screenshots/14-matrix-all-traffic-sg.png)
![Fixture matrix public-sg PASS](screenshots/15-matrix-public-sg.png)


<!--### Run

```powershell
# Full loop: apply → scan → compare → destroy
python run_matrix.py fixtures/public-sg

# Debug run: keep resources after scan
python run_matrix.py fixtures/public-sg --keep
```

### Result

```text
=== 2. running cspm-scanner ===
Scan finished: 1 finding(s). Report written to ...scan-public-sg.json
  HIGH: 1
[HIGH] EC2-001 sg-0deffab23fead56c9 (fixture-public-sg-20261225155424): SSH (port 22) is open to the internet

=== 3. compare ===
=== Comparing findings against expected.json ===
  [PASS] expected: {'check_id': 'EC2-001', 'severity': 'HIGH', 'title_contains': 'SSH', 'resource_contains': 'fixture-public-sg'}
  [PASS] forbidden: {'check_id': 'EC2-002', ...}

=== 4. terraform destroy ===
Destroy complete! Resources: 1 destroyed.

=== RESULT ===
PASS
```

![Fixture matrix public-sg PASS](screenshots/13a-matrix-public-sg-pass.png)
![Fixture matrix public-sg PASS](screenshots/13b-matrix-public-sg-pass.png)
-->

---

## Level 2 — IAM Attack Paths

### `iam:PassRole` on `*`

An identity with `iam:PassRole` on `Resource: "*"` can pass any role (including an admin role) to a service like EC2 or Lambda, then execute actions with that role's permissions — a classic privilege escalation path.

**Scanner check added:** `IAM-006` HIGH — detects customer-managed policies with `Effect: Allow`, `Action: iam:PassRole` (or `*` / `iam:*`), and `Resource: "*"`.

### Fixture: `iam-passrole`

Terraform creates:
- A target role (`fixture-passrole-target-role-...`)
- An IAM policy allowing `iam:PassRole` on `*` (`fixture-passrole-policy-...`)
- A test user (`fixture-passrole-user-...`)
- Attachment of the policy to the user

`expected.json` expects `IAM-006` HIGH and forbids `IAM-005` (the full-admin wildcard check — proving it doesn't false-positive on a PassRole-only policy).

### Run

```powershell
python run_matrix.py fixtures/iam-passrole --keep
```

![IAM passrole fixture PASS](screenshots/17-matrix-iam-passrole.png)


### Running the full matrix

```powershell
python run_matrix.py fixtures
```

![Fixture matrix summary PASS](screenshots/18-matrix-summary.png)
---

## 6. Lessons Learned

1. **Silent detection failures are the norm.** A type mismatch (`"22"` vs `22`) in an EventBridge pattern causes zero errors and zero matches. Always verify rules with `test-event-pattern` using real events.
2. **PowerShell quoting traps.** Use `file://pattern.json` with AWS CLI instead of inline JSON strings on Windows PowerShell 5.1.
3. **Trail vs Event History.** EventBridge consumes events from an active CloudTrail **trail**, not the 90-day Event History cache.
4. **SNS requires confirmation.** Unconfirmed email subscriptions remain `PendingConfirmation` and drop notifications.
5. **Remediation needs guardrails.** IAM roles for automation are often broad (`Resource: "*"`). Tag checks and dry-run modes in code are the actual safety net.
6. **Handler name matters.** AWS Lambda defaults to `lambda_function.lambda_handler`. Defining `handler` causes `Runtime.HandlerNotFound` (1.7 ms failure, no prints).
7. **Import transfers ownership.** Once a resource is imported into Terraform state, `destroy` will delete it — including resources originally auto-created by AWS.
8. **Console "My IP" trap.** The EC2 console can replace `0.0.0.0/0` with your `/32` IP when editing rules. The Lambda only remediates `0.0.0.0/0` by design, so `/32` rules are left alone.
9. **Fixtures prevent scanner drift.** Writing `expected.json` with both `expected` and `forbidden` checks catches missed findings and false positives when the scanner changes.