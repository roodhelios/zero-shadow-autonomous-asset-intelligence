"""Discover and run the bundled temporary exercises without optional imports at help time."""

import argparse
import importlib
import json
import sys


# Only these bundled exercises can run. User input never becomes a module path.
WORKFLOWS = (
    ("s3-case", "demo_s3_capture_case", "standard-library", "Review saved policy text, status and controls under one capture window"),
    ("s3-document", "demo_s3_policy_document", "standard-library", "Inventory saved bucket-policy statements without evaluating effective access"),
    ("s3-archive", "demo_s3_policy_archive", "standard-library", "Restore a saved S3 policy assessment with all original review inputs"),
    ("s3-access", "demo_s3_access_review", "standard-library", "Review saved bucket/account public-access controls with explicit unknowns"),
    ("s3-policy", "demo_s3_policy_review", "standard-library", "Bind saved S3 policy evidence to a retained assessment"),
    ("inventory", "demo_inventory", "standard-library", "Import, assess and reproduce saved osquery inventory"),
    ("assessment-backup", "demo_assessment_backup", "standard-library", "Restore an exact closed assessment backup"),
    ("assessment-archive", "demo_assessment_archive", "standard-library", "Restore an assessment with retained replay inputs"),
    ("ec2-compare", "demo_ec2_discovery_compare", "standard-library", "Compare two saved EC2 discovery batches"),
    ("ec2-addresses", "demo_ec2_addresses", "standard-library", "Explain changed interface address claims between saved EC2 batches"),
    ("ec2-timeline", "demo_ec2_timeline", "standard-library", "Review a sequence of saved EC2 observations"),
    ("ec2-checkpoint", "demo_ec2_checkpoint", "standard-library", "Check expected and supplied EC2 batches"),
    ("ec2-archive", "demo_ec2_archive", "standard-library", "Restore a saved EC2 sequence and its inputs"),
    ("ec2-review", "demo_ec2_review", "standard-library", "Compare independent EC2 review receipts"),
    ("ec2-history", "demo_ec2_history", "standard-library", "Reproduce ordered same-model EC2 reviews"),
    ("ec2-history-backup", "demo_ec2_history_backup", "standard-library", "Restore a closed EC2 review history"),
    ("ec2-history-archive", "demo_ec2_history_archive", "standard-library", "Restore EC2 history with replay inputs"),
    ("ec2-enrollment", "demo_ec2_enrollment", "standard-library", "Select and advance a reproduced history revision"),
    ("ec2-approval", "demo_ec2_approval", "requirements-review.txt", "Verify an enrolled key's history approval"),
    ("ec2-recipient", "demo_ec2_recipient", "requirements-review.txt", "Accept a signed selection under a local checkpoint"),
    ("ec2-operator", "demo_ec2_operator", "requirements-review.txt", "Require separately enrolled operator consent"),
)


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "s3-case":
        from .discovery.s3_capture_case import main as case_main
        return case_main(arguments[1:])
    if arguments and arguments[0] == "s3-document":
        from .discovery.s3_policy_document import main as document_main
        return document_main(arguments[1:])
    if arguments and arguments[0] == "s3-archive":
        from database.s3_policy_archive import main as archive_main
        return archive_main(arguments[1:])
    if arguments and arguments[0] == "s3-access":
        from .discovery.s3_access_review import main as access_main
        return access_main(arguments[1:])
    if arguments and arguments[0] == "discover-s3":
        from .discovery.s3_discovery import main as s3_main
        return s3_main(arguments[1:])
    if arguments and arguments[0] == "s3-policy":
        from .discovery.s3_policy_review import main as policy_main
        return policy_main(arguments[1:])
    # Retained-file tools own their argument parsers, including --help.
    if arguments and arguments[0] == "inventory":
        from .inventory_cli import main as inventory_main
        return inventory_main(arguments[1:])
    parser = argparse.ArgumentParser(description=(
        "Zero Shadow local exercises and retained inventory tools. Python 3.11+ on POSIX. "
        "Demos use bundled synthetic inputs and temporary files. No network or remediation actions. "
        "Retained-file commands: docs/local-workflows.md."))
    commands = parser.add_subparsers(dest="command", required=True)
    catalog = commands.add_parser("list", help="show exercises and dependency requirements")
    catalog.add_argument("--format", choices=("text", "json"), default="text")
    demo = commands.add_parser("demo", help="run one temporary synthetic exercise")
    demo.add_argument("workflow", choices=[item[0] for item in WORKFLOWS])
    explain = commands.add_parser('explain',help='inspect an exercise without importing or running it',allow_abbrev=False)
    explain.add_argument('workflow',choices=[item[0] for item in WORKFLOWS])
    explain.add_argument('--format',choices=('text','json'),default='text')
    commands.add_parser("inventory", help="retain and reproduce saved osquery inventory")
    commands.add_parser("discover-s3", help="import a saved S3 bucket listing without AWS access")
    commands.add_parser("s3-policy", help="bind saved policy-status and reviewed findings to an S3 identity")
    commands.add_parser("s3-access", help="review saved bucket/account controls with capture context")
    commands.add_parser("s3-archive", help="retain and restore complete saved S3 policy assessments")
    commands.add_parser("s3-document", help="inventory saved bucket-policy statements for review")
    commands.add_parser("s3-case", help="review saved S3 document, status and controls under one time window")
    args = parser.parse_args(arguments)
    if args.command == "list":
        if args.format == "json":
            print(json.dumps({"schema_version": 1, "workflows": [
                dict(name=name, dependencies=dependencies, description=description)
                for name, _, dependencies, description in WORKFLOWS]}, sort_keys=True))
        else:
            print("Temporary synthetic exercises, Python 3.11+ on POSIX. No network calls.")
            for name, _, dependencies, description in WORKFLOWS:
                print(f"{name}: {description} [{dependencies}]")
            print("Run: python -m engine demo NAME")
            print("Retained files and limits: docs/local-workflows.md")
        return 0
    name, module, dependencies, description = next(item for item in WORKFLOWS if item[0] == args.workflow)
    if args.command == 'explain':
        value=dict(schema_version=1,name=name,module='engine.'+module,
            command=['python','-m','engine.'+module],demo_command=['python','-m','engine','demo',name],
            dependencies=dependencies,description=description,guide='docs/local-workflows.md',
            executed=False,dependencies_checked=False)
        if args.format == 'json':print(json.dumps(value,sort_keys=True))
        else:
            print(name+': '+description)
            print('Underlying command: '+' '.join(value['command']))
            print('Catalog command: '+' '.join(value['demo_command']))
            print('Declared dependencies: '+dependencies+' (not checked or installed)')
            print('Guide: '+value['guide'])
            print('Inspection only. No exercise imported or executed.')
        return 0
    try:
        selected = importlib.import_module("engine." + module)
    except ImportError:
        print(f"error: exercise dependency unavailable; see {dependencies} and README.md", file=sys.stderr)
        return 2
    return selected.main()


if __name__ == "__main__":
    raise SystemExit(main())
