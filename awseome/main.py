import argparse

from .utils import aws_utils, print_utils
from .checks import check_iam_roles, check_s3_buckets, check_ec2_security_groups, check_rds_instances

def main():
    parser = argparse.ArgumentParser(description="awsEOme - AWS Security Assessment Tool")
    parser.add_argument("--profile", help="AWS profile name to use")
    parser.add_argument("--region", help="AWS region to target (overrides default configuration)")

    # Group for specific checks based on user choice
    check_group = parser.add_argument_group('Check Selection (runs all if none selected)')
    check_group.add_argument("--check-iam", action='store_true', help="Run IAM checks")
    check_group.add_argument("--check-s3", action='store_true', help="Run S3 checks")
    check_group.add_argument("--check-ec2-sg", action='store_true', help="Run EC2 Security Group checks")
    check_group.add_argument("--check-rds", action='store_true', help="Run RDS Instance checks")

    args = parser.parse_args()

    # Determine which checks to run
    run_all = not any([args.check_iam, args.check_s3, args.check_ec2_sg, args.check_rds])

    print_utils.print_separator("Starting awsEOme AWS Security Assessment")

    # Establish AWS Session
    session, account_id, region = aws_utils.get_aws_session(args.profile, args.region)
    if not session:
        # Error handled in get_aws_session
        return # Exit if session failed

    # Initialize necessary clients lazily
    iam_client = None
    s3_client = None
    ec2_client = None
    rds_client = None
    total_findings = 0

    try:
        # IAM Checks
        if run_all or args.check_iam:
            # IAM client is region-agnostic for list operations, but use session region for consistency
            iam_client = aws_utils.create_client(session, 'iam', region)
            if iam_client:
                total_findings += check_iam_roles(iam_client)

        # S3 Checks
        if run_all or args.check_s3:
            # S3 client needs a region, but list_buckets is global. Checks inside handle regionality.
            s3_client = aws_utils.create_client(session, 's3', region)
            if s3_client:
                 total_findings += check_s3_buckets(s3_client, account_id)

        # EC2 Security Group Checks
        if run_all or args.check_ec2_sg:
            ec2_client = aws_utils.create_client(session, 'ec2', region)
            if ec2_client:
                total_findings += check_ec2_security_groups(ec2_client)

        # RDS Checks
        if run_all or args.check_rds:
            rds_client = aws_utils.create_client(session, 'rds', region)
            if rds_client:
                total_findings += check_rds_instances(rds_client)

    except Exception as e:
         # Catch unexpected errors during check orchestration
         print_utils.print_error(f"An unexpected error occurred during checks execution: {e}")

    print_utils.print_separator(f"awsEOme Assessment Complete - {total_findings} Total Findings")

if __name__ == '__main__':
    # This allows running the main logic directly if needed,
    # intended way is via the scripts/run_awseome.py .

    main()
