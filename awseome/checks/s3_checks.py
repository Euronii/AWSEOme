import json
import boto3 # Need boto3 for api calls
from botocore.exceptions import ClientError
from ..utils.print_utils import print_finding, print_info, print_warning, print_separator

def check_s3_buckets(s3_client_initial, account_id):
    """Checks for publicly accessible S3 buckets."""
    print_separator("Starting S3 Bucket Check")
    checked_buckets = 0
    findings_found = 0
    try:
        response = s3_client_initial.list_buckets()
        buckets = response.get('Buckets', [])
        checked_buckets = len(buckets)

        for bucket in buckets:
            bucket_name = bucket['Name']
            print_info(f"Checking Bucket: {bucket_name}")
            regional_s3_client = s3_client_initial # Start with the initial client | the client which configd

            # Determine bucket region to make region-specific calls if needed
            try:
                location = s3_client_initial.get_bucket_location(Bucket=bucket_name)['LocationConstraint']
                # Buckets in us-east-1 return None, default client region works
                # e.xample. 'eu-west-1'
                bucket_region = location if location else 'us-east-1' # Explicitly use us-east-1 if None

                # Create a regional client if bucket region differs from initial client's region
                if bucket_region != s3_client_initial.meta.region_name:
                    print_info(f"  Bucket region ({bucket_region}) differs, creating regional client...")
                    # Need to get session from the client to create a new client with different region
                    regional_s3_client = boto3.client('s3', region_name=bucket_region,
                                                       aws_access_key_id=s3_client_initial._request_signer._credentials.access_key,
                                                       aws_secret_access_key=s3_client_initial._request_signer._credentials.secret_key,
                                                       aws_session_token=s3_client_initial._request_signer._credentials.token)

            except ClientError as e:
                # Handle common access denied when trying to get location - might hakppen with strict SCPs/policies
                if e.response['Error']['Code'] == 'AccessDenied':
                     print_warning(f"Access denied getting location for bucket {bucket_name}. Skipping ACL/Policy check for this bucket. Ensure 's3:GetBucketLocation' permission.")
                else:
                     print_warning(f"Could not get location for bucket {bucket_name}, skipping ACL/Policy check: {e.response['Error']['Code']}")
                continue # Skip to next bucket if location fails
            except Exception as e:
                 print_warning(f"Error determining region for bucket {bucket_name}, skipping ACL/Policy check: {e}")
                 continue

            # --- ACL Check acces control lists
            try:
                acl = regional_s3_client.get_bucket_acl(Bucket=bucket_name)
                for grant in acl['Grants']:
                    grantee = grant.get('Grantee', {})
                    uri = grantee.get('URI', '')
                    if grantee.get('Type') == 'Group' and ('AllUsers' in uri or 'AuthenticatedUsers' in uri):
                         permission = grant.get('Permission')
                         grantee_name = uri.split('/')[-1] # Get 'AllUsers' or 'AuthenticatedUsers'
                         print_finding(
                             check_type="S3", severity="HIGH", resource_id=f"s3://{bucket_name}",
                             issue=f"Bucket ACL grants '{permission}' permission to '{grantee_name}'.",
                             remediation="Review bucket ACLs. Use S3 Block Public Access settings and prefer bucket policies over ACLs."
                         )
                         findings_found += 1
            except ClientError as e:
                if e.response['Error']['Code'] == 'AccessDenied':
                     print_info(f"  Access denied checking ACL for {bucket_name} (likely Block Public Access - good). Ensure 's3:GetBucketAcl' permission if needed.")
                else:
                    print_warning(f"Could not get ACL for bucket {bucket_name}: {e.response['Error']['Code']}")
            except Exception as e:
                 print_warning(f"Error processing ACL for bucket {bucket_name}: {e}")

            # Policy Check 
            try:
                policy_str = regional_s3_client.get_bucket_policy(Bucket=bucket_name)['Policy']
                policy = json.loads(policy_str)
                statements = policy.get('Statement', [])
                if isinstance(statements, dict): statements = [statements]

                for statement in statements:
                    principal = statement.get('Principal', {})
                    effect = statement.get('Effect')
                    condition = statement.get('Condition') # Check if conditions exist

                    is_public_stmt = False
                    if effect == 'Allow':
                    
                        # A full condition evaluation is complex and beyond this basic check.
                        # I need to primarily flag unconditional public access.
                        if (principal == '*' or principal.get('AWS') == '*'):
                            if not condition: # Flag if no conditions are present
                                is_public_stmt = True
                            else:
                                # Basic check: Does condition allow specific IPs? If yes, maybe not fully public. BUt if it allows still badd
                                # A Condition allowing broad access is still bad.
                                print_info(f"  Policy statement {statement.get('Sid', 'No SID')} for s3://{bucket_name} has Principal * but includes Conditions. Manual review recommended.")
                               

                    if is_public_stmt:
                        print_finding(
                            check_type="S3", severity="HIGH", resource_id=f"s3://{bucket_name}",
                            issue=f"Bucket policy statement ({statement.get('Sid', 'No SID')}) allows public access via Principal: {json.dumps(principal)} without strong conditions.",
                            remediation="Review bucket policy. Use S3 Block Public Access. Avoid Principal '*' unless required and use Conditions to restrict access."
                        )
                        findings_found += 1

            except ClientError as e:
                if e.response['Error']['Code'] == 'NoSuchBucketPolicy':
                    print_info(f"  No bucket policy found for {bucket_name}.")
                elif e.response['Error']['Code'] == 'AccessDenied':
                     print_info(f"  Access denied checking Policy for {bucket_name}. Ensure 's3:GetBucketPolicy' permission.")
                else:
                    print_warning(f"Could not get policy for bucket {bucket_name}: {e.response['Error']['Code']}")
            except (json.JSONDecodeError, TypeError) as e:
                print_warning(f"Could not parse policy JSON for bucket {bucket_name}: {e}")
            except Exception as e:
                 print_warning(f"Error processing policy for bucket {bucket_name}: {e}")

    except ClientError as e:
        print_warning(f"Error listing S3 buckets: {e}. Ensure 's3:ListAllMyBuckets' permission.")
    except Exception as e:
        print_warning(f"An unexpected error occurred during S3 checks: {e}")

    print_separator(f"Finished S3 Bucket Check ({checked_buckets} buckets checked, {findings_found} findings)")
    return findings_found