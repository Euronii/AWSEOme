def print_finding(check_type, severity, resource_id, issue, remediation):
    """Formats and prints a security finding."""
    # We can use color for trigger red for critical it gives alertiness
    # For simplicity, we ll keep it plain text.
    print(f"\n-- [{check_type}] Finding --")
    print(f"   Severity: {severity}")
    print(f"   Resource: {resource_id}")
    print(f"   Issue: {issue}")
    print(f"   Remediation: {remediation}")
    print("-" * 25)

def print_info(message):
    """Prints informational messages."""
    print(f"[*] {message}")

def print_warning(message):
    """Prints warning messages."""
    print(f"[!] Warning: {message}")

def print_error(message, exit_code=None):
    """Prints error messages and optionally exits."""
    print(f"[!] Error: {message}")
    if exit_code is not None:
        exit(exit_code)

def print_separator(title=""):
    """Prints a separator line with an optional title."""
    if title:
        print(f"\n[*] --- {title} ---")
    else:
        print("\n" + "-" * 40)