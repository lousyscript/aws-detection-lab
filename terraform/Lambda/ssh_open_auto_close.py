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