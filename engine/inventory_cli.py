"""Retain and reproduce saved osquery or S3 inventory through local tools."""

import argparse
from importlib import import_module
import sys


# Fixed modules only. Arguments remain subject to each tool's existing validation.
COMMANDS = {
    "import": ("database.inventory_cli", "store a saved export in a new discovery database"),
    "export": ("database.inventory_export_cli", "inspect retained inventory and source coverage"),
    "assess": ("database.inventory_assessment_cli", "retain supplied findings and ownership decisions"),
    "verify": ("database.inventory_assessment_verify", "reproduce an assessment against its original export"),
    "queue": ("database.inventory_assessment_queue", "export a pinned assessment's dated work queue"),
    "routing-preview": ("database.inventory_routing_preview", "compare proposed routing against a reproduced assessment"),
    "routing-compare": ("database.inventory_routing_compare", "compare two ownership proposals on the same retained findings"),
    "queue-table": ("database.inventory_assessment_table", "review dated priorities and unassessed assets in a private CSV"),
    "investigate": ("database.inventory_investigation", "trace one asset's observations, findings and dated work in private HTML"),
    "lookup": ("database.inventory_lookup", "find candidate exact IDs from a retained hostname or source record without choosing an asset"),
    "recovery-proposal": ("database.inventory_recovery_decision", "retain and replay a supplied recovery proposal without replacing either history"),
    "response-history": ("database.inventory_response_history_compare", "compare independently pinned accepted response histories without selecting a winner"),
    "accepted-responses": ("database.inventory_response_acceptance", "retain verified response revisions with independent predecessor checks"),
    "enrolled-responses": ("database.inventory_response_authority", "attribute exact response revisions under a separately pinned reviewer key policy"),
    "identity-responses": ("database.inventory_identity_responses", "retain supplied hypotheses against exact original-row identity groups"),
    "identity-review": ("database.inventory_identity_review", "review original-row-linked osquery FQDN and UUID claims without changing assets"),
    "verify-routing-compare": ("database.inventory_routing_compare", "reproduce a received comparison of ownership proposals"),
    "verify-routing-preview": ("database.inventory_routing_preview", "reproduce a received ownership routing preview"),
    "verify-queue": ("database.inventory_assessment_queue_verify", "reproduce a queue using independent pins and date"),
}


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Commands:\n" + "\n".join(f"  {name:14} {description}"
            for name, (_, description) in COMMANDS.items()) +
            "\n\nUse COMMAND --help for paths, scope, pins and date requirements.")
    parser.add_argument("command", choices=COMMANDS)
    parser.add_argument("arguments", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
    if not arguments:
        parser.print_help()
        return 0
    selected = parser.parse_args(arguments)
    tool = import_module(COMMANDS[selected.command][0])
    handler = tool.verify_main if selected.command in {"verify-routing-preview", "verify-routing-compare"} else tool.main
    return handler(selected.arguments)


if __name__ == "__main__":
    raise SystemExit(main())
