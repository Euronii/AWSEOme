from botocore.exceptions import ClientError
from ..utils.print_utils import print_finding, print_info, print_warning, print_separator

def check_rds_instances(rds_client):
    """Checks RDS instances for lack of encryption at rest."""
    print_separator("Starting RDS Instance Check")
    checked_instances = 0
    findings_found = 0
    try:
        paginator = rds_client.get_paginator('describe_db_instances')
        for page in paginator.paginate():
            for instance in page['DBInstances']:
                checked_instances += 1
                instance_id = instance['DBInstanceIdentifier']
                instance_arn = instance['DBInstanceArn']
                print_info(f"Checking RDS Instance: {instance_id}")

                # Check Storage Encryption
                if not instance.get('StorageEncrypted', False):
                    print_finding(
                        check_type="RDS", severity="MEDIUM", resource_id=instance_arn,
                        issue="RDS instance storage is not encrypted at rest.",
                        remediation="Enable storage encryption. This often requires creating a snapshot, copying it encrypted, and restoring a new instance."
                    )
                    findings_found += 1

                # Check Public Accessibility (Optional but good)
                if instance.get('PubliclyAccessible', False):
                     print_finding(
                        check_type="RDS", severity="HIGH", resource_id=instance_arn,
                        issue="RDS instance is publicly accessible.",
                        remediation="Set 'PubliclyAccessible' to false unless absolutely required. Control access via Security Groups and VPC routing."
                    )
                     findings_found += 1

                # Note: Could add checks for associated security groups allowing 0.0.0.0/0, backup retention, etc.

    except ClientError as e:
        print_warning(f"Error describing RDS instances: {e}. Ensure 'rds:DescribeDBInstances' permission.")
    except Exception as e:
        print_warning(f"An unexpected error occurred during RDS checks: {e}")

    print_separator(f"Finished RDS Instance Check ({checked_instances} instances checked, {findings_found} findings)")
    return findings_found