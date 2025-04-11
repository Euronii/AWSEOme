from botocore.exceptions import ClientError
from ..utils.print_utils import print_finding, print_info, print_warning, print_separator

# Ports considered sensitive when exposed to 0.0.0.0/0 or ::/0 if open to the public not good
SENSITIVE_PORTS = [20, 21, 22, 23, 25, 53, 110, 135, 137, 138, 139, 143, 445, 1433, 1434, 1521, 3306, 3389, 5432, 5900, 8080]

def check_ec2_security_groups(ec2_client):
    """Checks EC2 Security Groups for unrestricted ingress rules."""
    print_separator("Starting EC2 Security Group Check")
    checked_sgs = 0
    findings_found = 0
    try:
        paginator = ec2_client.get_paginator('describe_security_groups')
        for page in paginator.paginate():
            for sg in page['SecurityGroups']:
                checked_sgs += 1
                group_id = sg['GroupId']
                group_name = sg['GroupName']
                print_info(f"Checking Security Group: {group_name} ({group_id})")

                for perm in sg.get('IpPermissions', []):
                    from_port = perm.get('FromPort')
                    to_port = perm.get('ToPort')
                    ip_protocol = perm.get('IpProtocol') # -1 means all protocols 

                    is_sensitive_port_range = False
                    is_all_ports = (ip_protocol == '-1' or (from_port == 0 and to_port == 65535))

                    if not is_all_ports and from_port is not None and to_port is not None:
                         # Check if any sensitive port falls within the FromPort-ToPort range
                         is_sensitive_port_range = any(p in range(from_port, to_port + 1) for p in SENSITIVE_PORTS)

                    port_info = f"All protocols" if ip_protocol == '-1' else f"Protocol: {ip_protocol}"
                    if from_port is not None:
                        port_info = f"Port(s): {from_port}-{to_port} ({ip_protocol})"


                    # Check IPv4 ranges publicly 
                    for ip_range in perm.get('IpRanges', []):
                        if ip_range.get('CidrIp') == '0.0.0.0/0':
                            severity = "HIGH" if is_all_ports or is_sensitive_port_range else "MEDIUM"
                            print_finding(
                                check_type="EC2-SG", severity=severity, resource_id=group_id,
                                issue=f"Unrestricted IPv4 ingress ({ip_range['CidrIp']}) allowed for {port_info}.",
                                remediation="Review rule. Restrict source CIDR to known IPs. Avoid 0.0.0.0/0 unless necessary (e.g., port 80/443 for web)."
                            )
                            findings_found += 1

                    # Check IPv6 ranges
                    for ipv6_range in perm.get('Ipv6Ranges', []):
                         if ipv6_range.get('CidrIpv6') == '::/0':
                            severity = "HIGH" if is_all_ports or is_sensitive_port_range else "MEDIUM"
                            print_finding(
                                check_type="EC2-SG", severity=severity, resource_id=group_id,
                                issue=f"Unrestricted IPv6 ingress ({ipv6_range['CidrIpv6']}) allowed for {port_info}.",
                                remediation="Review rule. Restrict source IPv6 CIDR to known IPs. Avoid ::/0 unless necessary."
                            )
                            findings_found += 1

    except ClientError as e:
        print_warning(f"Error describing EC2 Security Groups: {e}. Ensure 'ec2:DescribeSecurityGroups' permission.")
    except Exception as e:
        print_warning(f"An unexpected error occurred during EC2 Security Group checks: {e}")

    print_separator(f"Finished EC2 Security Group Check ({checked_sgs} groups checked, {findings_found} findings)")
    return findings_found