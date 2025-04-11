import json
from botocore.exceptions import ClientError
from ..utils.print_utils import print_finding, print_info, print_warning, print_separator

def check_iam_roles(iam_client):
    """Checks for overly permissive IAM roles."""
    print_separator("Starting IAM Role Check")
    checked_roles = 0
    findings_found = 0
    try:
        paginator = iam_client.get_paginator('list_roles')
        for page in paginator.paginate():
            for role in page['Roles']:
                checked_roles += 1
                role_name = role['RoleName']
                role_arn = role['Arn']
                print_info(f"Checking Role: {role_name}")

                # Look for AdministratorAccess Managed Policy 
                try:
                    attached_policies = iam_client.list_attached_role_policies(RoleName=role_name)
                    for policy in attached_policies['AttachedPolicies']:
                        if policy['PolicyArn'] == 'arn:aws:iam::aws:policy/AdministratorAccess':
                            print_finding(
                                check_type="IAM", severity="CRITICAL", resource_id=role_arn,
                                issue="Role has AdministratorAccess managed policy attached.",
                                remediation="Review role permissions. Replace AdministratorAccess with specific policies following least privilege."
                            )
                            findings_found += 1
                except ClientError as e:
                    print_warning(f"Could not list attached policies for role {role_name}: {e.response['Error']['Code']}")

                # Check Inline Policies for '*:*' permissions | or *all look policies example
                try:
                    inline_policy_names = iam_client.list_role_policies(RoleName=role_name)['PolicyNames']
                    for policy_name in inline_policy_names:
                        try:
                            policy_doc = iam_client.get_role_policy(RoleName=role_name, PolicyName=policy_name)['PolicyDocument']
                            statements = policy_doc.get('Statement', [])
                            if isinstance(statements, dict): statements = [statements] # Handle single statement

                            for statement in statements:
                                if (statement.get('Effect') == 'Allow' and
                                    statement.get('Action') == '*' and
                                    statement.get('Resource') == '*'):
                                    print_finding(
                                        check_type="IAM", severity="CRITICAL", resource_id=f"{role_arn} (Inline Policy: {policy_name})",
                                        issue="Role has an inline policy allowing '*:*' (all actions on all resources).",
                                        remediation="Review inline policy. Replace '*:*' with specific permissions following least privilege."
                                    )
                                    findings_found += 1
                                    break 
                        except ClientError as e:
                             print_warning(f"Could not get inline policy '{policy_name}' for role {role_name}: {e.response['Error']['Code']}")
                        except Exception as e:
                             print_warning(f"Error parsing inline policy '{policy_name}' for role {role_name}: {e}")
                except ClientError as e:
                     print_warning(f"Could not list inline policies for role {role_name}: {e.response['Error']['Code']}")

                # Check Trust Policy for overly permissive principals
                try:
                   trust_policy = role.get('AssumeRolePolicyDocument', {})
                   statements = trust_policy.get('Statement', [])
                   if isinstance(statements, dict): statements = [statements]

                   for statement in statements:
                       principal = statement.get('Principal', {})
                       if statement.get('Effect') == 'Allow' and (principal == '*' or principal.get('AWS') == '*'):
                           print_finding(
                               check_type="IAM", severity="HIGH", resource_id=role_arn,
                               issue="Role trust policy allows any AWS principal ('*') to assume this role.",
                               remediation="Review trust policy. Restrict Principal to specific AWS accounts, services, or IAM entities."
                           )
                           findings_found += 1
                           break # Found risky principal, move to next role
                except Exception as e:
                    print_warning(f"Error parsing trust policy for role {role_name}: {e}")

    except ClientError as e:
        print_warning(f"Error listing IAM roles: {e}. Ensure 'iam:ListRoles', 'iam:ListAttachedRolePolicies', etc. permissions.")
    except Exception as e:
        print_warning(f"An unexpected error occurred during IAM checks: {e}")

    print_separator(f"Finished IAM Role Check ({checked_roles} roles checked, {findings_found} findings)")
    return findings_found