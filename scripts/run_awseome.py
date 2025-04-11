import os
import sys


project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

try:
    from awseome.main import main
except ImportError as e:
    print(f"Error: Could not import the 'awseome' package.")
    print(f"Ensure the project structure is correct and you are running from the 'scripts' directory or have installed the package.")
    print(f"Details: {e}")
    sys.exit(1)


if __name__ == "__main__":
    main()