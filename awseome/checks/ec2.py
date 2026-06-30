"""EC2 checks. Regional scope.

Security groups with unrestricted ingress (0.0.0.0/0 or ::/0), and public
EBS snapshots. Severity rises when the exposed port range includes a sensitive
service port.
"""

from __future__ import annotations

from typing import List, Optional

from botocore.exceptions import ClientError

from ..core.finding import Finding, Severity
from .base import Check, Context, register

SENSITIVE_PORTS = frozenset([
    20, 21, 22, 23, 25, 53, 110, 135, 137, 138, 139, 143, 445,
    1433, 1434, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 27017,
])


def _port_label(proto: str, from_port: Optional[int], to_port: Optional[int]) -> str:
    if proto == "-1":
        return "all protocols/ports"
    if from_port is None:
        return f"protocol {proto}"
    if from_port == to_port:
        return f"port {from_port}/{proto}"
    return f"ports {from_port}-{to_port}/{proto}"


def _is_sensitive(from_port: Optional[int], to_port: Optional[int], proto: str) -> bool:
    if proto == "-1" or (from_port == 0 and to_port == 65535):
        return True
    if from_port is None or to_port is None:
        return False
    return any(from_port <= p <= to_port for p in SENSITIVE_PORTS)


class Ec2SecurityGroupCheck(Check):
    key = "ec2-sg"
    service = "EC2"
    title = "Security groups: unrestricted public ingress"
    scope = "regional"

    def run(self, ctx: Context) -> List[Finding]:
        findings: List[Finding] = []
        ec2 = ctx.session.client("ec2", region_name=ctx.region)
        try:
            pages = ec2.get_paginator("describe_security_groups").paginate()
        except ClientError:
            return findings
        for page in pages:
            for sg in page["SecurityGroups"]:
                findings.extend(self._check_sg(sg, ctx))
        return findings

    def _check_sg(self, sg, ctx) -> List[Finding]:
        out: List[Finding] = []
        gid = sg["GroupId"]
        for perm in sg.get("IpPermissions", []):
            proto = perm.get("IpProtocol")
            fp, tp = perm.get("FromPort"), perm.get("ToPort")
            sensitive = _is_sensitive(fp, tp, proto)
            label = _port_label(proto, fp, tp)
            for rng, key, cidr_field in (
                (perm.get("IpRanges", []), "CidrIp", "0.0.0.0/0"),
                (perm.get("Ipv6Ranges", []), "CidrIpv6", "::/0"),
            ):
                for entry in rng:
                    if entry.get(key) == cidr_field:
                        out.append(Finding(
                            service="EC2", check_id="ec2-sg-open-ingress",
                            severity=Severity.HIGH if sensitive else Severity.MEDIUM,
                            title="Security group open to the internet",
                            resource=gid, region=ctx.region, account_id=ctx.account_id,
                            description=f"Ingress from {cidr_field} allowed for {label}.",
                            remediation="Restrict the source CIDR to known addresses; avoid 0.0.0.0/0 except for public web ports.",
                        ))
        return out


class Ec2PublicSnapshotCheck(Check):
    key = "ec2-snapshots"
    service = "EC2"
    title = "EBS snapshots shared publicly"
    scope = "regional"

    def run(self, ctx: Context) -> List[Finding]:
        findings: List[Finding] = []
        ec2 = ctx.session.client("ec2", region_name=ctx.region)
        try:
            snaps = ec2.describe_snapshots(OwnerIds=["self"]).get("Snapshots", [])
        except ClientError:
            return findings
        for snap in snaps:
            sid = snap["SnapshotId"]
            try:
                attr = ec2.describe_snapshot_attribute(SnapshotId=sid, Attribute="createVolumePermission")
            except ClientError:
                continue
            for perm in attr.get("CreateVolumePermissions", []):
                if perm.get("Group") == "all":
                    findings.append(Finding(
                        service="EC2", check_id="ec2-public-snapshot", severity=Severity.HIGH,
                        title="EBS snapshot is public", resource=sid,
                        region=ctx.region, account_id=ctx.account_id,
                        description="The snapshot is shared with all AWS accounts and is publicly restorable.",
                        remediation="Remove the public createVolumePermission from the snapshot.",
                    ))
        return findings


class Ec2PublicAmiCheck(Check):
    key = "ec2-amis"
    service = "EC2"
    title = "AMIs shared publicly"
    scope = "regional"

    def run(self, ctx: Context) -> List[Finding]:
        findings: List[Finding] = []
        ec2 = ctx.session.client("ec2", region_name=ctx.region)
        try:
            images = ec2.describe_images(Owners=["self"]).get("Images", [])
        except ClientError:
            return findings
        for img in images:
            if img.get("Public"):
                findings.append(Finding(
                    service="EC2", check_id="ec2-public-ami", severity=Severity.HIGH,
                    title="AMI is public", resource=img["ImageId"],
                    region=ctx.region, account_id=ctx.account_id,
                    description="The AMI is shared with all AWS accounts and may expose baked-in code or secrets.",
                    remediation="Remove the 'all' launch permission to make the AMI private.",
                ))
        return findings


register(Ec2SecurityGroupCheck())
register(Ec2PublicSnapshotCheck())
register(Ec2PublicAmiCheck())
