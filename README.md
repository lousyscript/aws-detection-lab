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

## 4. Next Step — Lambda Auto-Close (Dry-Run → Live)

- [ ] Create IAM role `detection-lab-remediate-role`
- [ ] Deploy Lambda `ssh-open-auto-close` (`DRY_RUN=true`)
- [ ] Verify dry-run log: `DRY RUN: would revoke on sg-...`
- [ ] Flip `DRY_RUN=false` and prove the auto-close loop
- [ ] Capture CloudTrail pair (`AuthorizeSecurityGroupIngress` → `RevokeSecurityGroupIngress`)
- [ ] Add `screenshots/04-lambda-dryrun.png`, `05-sg-closed.png`, `06-cloudtrail-pair.png`
- [ ] Redact and flip repo to **Public**

---

## 5. Lessons Learned

1. **Silent failures are normal in detection.** A string vs integer mismatch in EventBridge (`"22"` vs `22`) gives zero errors and zero matches. Always test rules with `aws events test-event-pattern` against real CloudTrail events.
2. **PowerShell quoting traps.** Use `file://pattern.json` with AWS CLI instead of inline JSON strings on Windows PowerShell 5.1.
3. **Trail vs Event History.** EventBridge only consumes events from an active CloudTrail **trail**, not the 90-day Event History cache.
4. **SNS requires confirmation.** Unconfirmed email subscriptions remain `PendingConfirmation` and drop notifications.
5. **Remediation needs guardrails.** When Lambda IAM policies are broad, tag checks and dry-run modes in code are what keep automation safe.