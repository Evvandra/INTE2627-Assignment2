#   1. The proposing node broadcasts a signed record to all other nodes.
#   2. Each receiving node independently verifies the signature.
#   3. Each node casts a vote: ACCEPT (signature valid) or REJECT (invalid).
#   4. Votes are collected. If >= THRESHOLD nodes accept, consensus is reached.
#   5. All nodes store the record locally.

TOTAL_NODES = 4
ACCEPT_THRESHOLD = 3   # Require 3 out of 4 votes to accept (tolerates 1 fault)


def run_consensus(proposer_node, all_nodes: dict, bundle: dict) -> dict:
    votes = {}

    for node_id, node in all_nodes.items():
        if node_id == proposer_node.node_id:
            # Proposer auto-accepts its own valid record
            votes[node_id] = True
        else:
            # Each peer independently verifies the signature
            vote = node.verify_signature(bundle)
            votes[node_id] = vote

    accept_count = sum(1 for v in votes.values() if v)
    reject_count = TOTAL_NODES - accept_count
    consensus_reached = accept_count >= ACCEPT_THRESHOLD

    return {
        "votes": votes,
        "accept_count": accept_count,
        "reject_count": reject_count,
        "threshold": ACCEPT_THRESHOLD,
        "consensus_reached": consensus_reached,
    }
