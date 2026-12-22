# AWS Detection Lab — SSH Open to World → Alert → Auto-Close

Hands-on detection engineering and automated response project on AWS. 

This is the **thin slice** (Phase 1) of an upgraded cloud detection lab: starting with a single end-to-end vertical slice — detecting and alerting when an SSH rule is opened to `0.0.0.0/0` — before expanding into IAM attack paths, MITRE ATT&CK mapping, and keyless CI/CD.

**Services used:** CloudTrail, EventBridge, SNS, EC2 Security Groups, IAM, Lambda
**Region:** `eu-north-1` (Stockholm)

---

## Architecture

```mermaid
flowchart TD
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

## 6. Lessons Learned

1. **Silent detection failures are the norm.** A type mismatch (`"22"` vs `22`) in an EventBridge pattern causes zero errors and zero matches. Always verify rules with `test-event-pattern` using real events.
2. **PowerShell quoting traps.** Use `file://pattern.json` with AWS CLI instead of inline JSON strings on Windows PowerShell 5.1.
3. **Trail vs Event History.** EventBridge consumes events from an active CloudTrail **trail**, not the 90-day Event History cache.
4. **SNS requires confirmation.** Unconfirmed email subscriptions remain `PendingConfirmation` and drop notifications.
5. **Remediation needs guardrails.** IAM roles for automation are often broad (`Resource: "*"`). Tag checks and dry-run modes in code are the actual safety net.
6. **Handler name matters.** AWS Lambda defaults to `lambda_function.lambda_handler`. Defining `handler` causes `Runtime.HandlerNotFound` (1.7 ms failure, no prints).
7. **Import transfers ownership.** Once a resource is imported into Terraform state, `destroy` will delete it — including resources originally auto-created by AWS.
8. **Console "My IP" trap.** The EC2 console can replace `0.0.0.0/0` with your `/32` IP when editing rules. The Lambda only remediates `0.0.0.0/0` by design, so `/32` rules are left alone.