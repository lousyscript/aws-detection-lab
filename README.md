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

![Lambda dry-run log](screenshots/04-lambda-dryrun.png)

### Live Auto-Close Test

After changing `DRY_RUN` to `false` and re-triggering:

1. The Security Group inbound rule was automatically removed.
2. CloudWatch Logs showed `REVOKED world-open SSH on sg-0f36b2939879a9834`.
3. CloudTrail showed the event pair: `AuthorizeSecurityGroupIngress` (manual) followed by `RevokeSecurityGroupIngress` (Lambda).

![Security Group closed after auto-remediation](screenshots/05-sg-closed.png)

![CloudTrail Authorize and Revoke pair](screenshots/06-cloudtrail-pair.png)

![Lambda live revoke log](screenshots/07-lambda-live.png)
---

## 5. Next Steps

- [x] Create IAM role `detection-lab-remediate-role`
- [x] Deploy Lambda `ssh-open-auto-close` (`DRY_RUN=true`)
- [x] Verify dry-run log: `DRY RUN: would revoke on sg-...`
- [x] Flip `DRY_RUN=false` and prove the auto-close loop
- [x] Capture CloudTrail pair (`AuthorizeSecurityGroupIngress` → `RevokeSecurityGroupIngress`)
- [ ] Add screenshots `04-lambda-dryrun.png`, `05-sg-closed.png`, `06-cloudtrail-pair.png`, `07-lambda-live.png` *(redacted)*
- [ ] Flip repo visibility to **Public**
- [ ] Phase 2: Migrate the manual console setup to Terraform (`aws-detection-lab/terraform/`)

---

## 5. Lessons Learned

1. **Silent failures are normal in detection.** A string vs integer mismatch in EventBridge (`"22"` vs `22`) gives zero errors and zero matches. Always test rules with `aws events test-event-pattern` against real CloudTrail events.
2. **PowerShell quoting traps.** Use `file://pattern.json` with AWS CLI instead of inline JSON strings on Windows PowerShell 5.1.
3. **Trail vs Event History.** EventBridge only consumes events from an active CloudTrail **trail**, not the 90-day Event History cache.
4. **SNS requires confirmation.** Unconfirmed email subscriptions remain `PendingConfirmation` and drop notifications.
5. **Remediation needs guardrails.** When Lambda IAM policies are broad, tag checks and dry-run modes in code are what keep automation safe.
6. **Lambda handler name matters.** AWS runtime defaults to `lambda_function.lambda_handler`. If your code defines `handler`, you get `Runtime.HandlerNotFound` — no prints, just a 1.7ms failed run.
7. **Console work is fragile; IaC is repeatable.** Every manual click here (EventBridge rule, SNS confirmation, IAM inline policy, Lambda deploy) can be expressed in Terraform. Converting this slice to IaC is the next phase.