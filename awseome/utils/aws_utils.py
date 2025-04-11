import boto3
from botocore.exceptions import ClientError, NoCredentialsError, PartialCredentialsError, NoRegionError
from .print_utils import print_error, print_info

def get_aws_session(profile_name, region_name):
    """Creates and returns a boto3 session, handling common errors."""
    try:
        session = boto3.Session(profile_name=profile_name, region_name=region_name)
        # Validate creds early maan
        sts = session.client('sts')
        identity = sts.get_caller_identity()
        account_id = identity['Account']
        resolved_region = session.region_name # Get region resolved by Session

        if not resolved_region:
             print_error("AWS region not configured or resolved.", 1)
             # This line might not be reached if NoRegionError is caught, but good practice

        print_info(f"Using AWS Profile: {profile_name if profile_name else 'default'}")
        print_info(f"Target Account ID: {account_id}")
        print_info(f"Using AWS Region: {resolved_region}")

        return session, account_id, resolved_region # Return session, account_id and resolved region

    except (NoCredentialsError, PartialCredentialsError):
        print_error("AWS credentials not found or incomplete.\n"
                    "    Configure via AWS CLI (`aws configure`), environment variables, or IAM role.", 1)
    except NoRegionError:
         print_error("AWS region not configured.\n"
                     "    Specify region via --region argument, AWS_DEFAULT_REGION env var, or AWS config file.", 1)
    except ClientError as e:
        error_code = e.response['Error']['Code']
        if error_code == 'ExpiredTokenException':
            print_error(f"AWS credentials for profile '{profile_name or 'default'}' are expired.", 1)
        elif error_code in ['InvalidClientTokenId', 'SignatureDoesNotMatch', 'AuthFailure']:
             print_error(f"Invalid AWS credentials for profile '{profile_name or 'default'}'. Verify keys/token.", 1)
        elif error_code == 'AccessDenied':
             print_error(f"Access denied validating credentials. Ensure STS GetCallerIdentity permission.", 1)
        else:
            print_error(f"AWS ClientError connecting: {e}", 1)
    except Exception as e:
        print_error(f"An unexpected error occurred setting up AWS session: {e}", 1)

    # Should not reach here if errors occurred due to exit(1)
    return None, None, None

def create_client(session, service_name, region_name):
    """Creates an AWS service client with error handling."""
    try:
        return session.client(service_name, region_name=region_name)
    except Exception as e:
        print_error(f"Failed to create Boto3 client for {service_name} in {region_name}: {e}")
        # Depending on desired behavior, you might return None or raise the exception
        return None