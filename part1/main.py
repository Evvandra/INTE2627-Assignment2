# Part 1 CLI — Secure Record Insertion
#   1. RSA key derivation for all 4 inventory nodes
#   2. Inventory A creates and signs a new record (Task 1)
#   3. Other nodes verify the signature (Task 1)
#   4. Consensus vote across all nodes (Task 2)
#   5. Record stored on all nodes upon successful consensus (Task 2)

import os
import sys

# Ensure imports resolve correctly when running from the part1/ directory
sys.path.insert(0, os.path.dirname(__file__))

from keys_config import INVENTORY_KEYS, NEW_RECORD
from rsa_crypto import derive_rsa_keys, hash_record
from inventory_node import InventoryNode
from consensus import run_consensus, ACCEPT_THRESHOLD, TOTAL_NODES

# Display helpers
def banner(title: str):
    width = 70
    print("\n" + "=" * width)
    print(f"  {title}")
    print("=" * width)

def section(title: str):
    print(f"\n{'─' * 60}")
    print(f"  {title}")
    print(f"{'─' * 60}")

def step(num: int, desc: str):
    print(f"\n  [Step {num}] {desc}")


# Phase 0 — Initialise all nodes and show key derivation
def phase_key_generation(nodes: dict):
    banner("PHASE 0 — RSA Key Generation for All Inventory Nodes")
    print("""
  Each inventory node derives its RSA key pair from its given p, q, e:
    n     = p × q
    φ(n)  = (p − 1)(q − 1)
    d     = e⁻¹ mod φ(n)       [private key — computed via Extended Euclidean]
    Public Key  = (e, n)
    Private Key = (d, n)
""")

    for node_id, node in nodes.items():
        k = node.keys
        section(f"Inventory {node_id} — Key Derivation")
        print(f"  p        = {k['p']}")
        print(f"  q        = {k['q']}")
        print(f"  n        = {k['n']}")
        print(f"  φ(n)     = {k['phi_n']}")
        print(f"  e        = {k['e']}   (public exponent)")
        print(f"  d        = {k['d']}   (private exponent)")
        print(f"\n  ✔  Public Key  (e, n) derived.")
        print(f"  ✔  Private Key (d, n) derived.")
        input("\n  Press Enter to continue...")


# Phase 1 — Show initial state of all nodes
def phase_show_initial_state(nodes: dict):
    banner("PHASE 1 — Initial Inventory Records (All Nodes)")
    print("""
  Each node holds identical records at startup (replicated ledger).
  A new record will be proposed and must pass signature verification
  and consensus before being added to all nodes.
""")
    for node_id, node in nodes.items():
        print(f"\n  Inventory {node_id}:")
        node.display_records()
    input("\n  Press Enter to continue...")


# Phase 2 — Task 1: Signing
def phase_signing(proposer: InventoryNode) -> dict:
    banner("PHASE 2 — TASK 1: Digital Signature (Record Creation & Signing)")
    print(f"""
  Scenario: Inventory A has received a new shipment (item 004).
  It creates a new record and must sign it BEFORE broadcasting to peers.

  This ensures:
    • Authenticity  — other nodes know the record truly came from A.
    • Integrity     — any tampering after signing will be detectable.
    • Non-repudiation — A cannot later deny having submitted this record.

  Algorithm: RSA Digital Signature with MD5 hash (as in Lecture 3)
    Step 1 : Hash the record       →  m  = MD5(record)  [hex → decimal]
    Step 2 : Sign the hash         →  s  = m^d mod n
    Step 3 : Broadcast {{record, s}} →  other nodes verify using A's public key
""")

    step(1, "New record to be submitted by Inventory A:")
    r = NEW_RECORD
    print(f"\n    item_id  = {r['item_id']}")
    print(f"    quantity = {r['quantity']}")
    print(f"    price    = {r['price']}")
    print(f"    location = {r['location']}")
    input("\n  Press Enter to hash the record...")

    step(2, "Hashing the record with MD5:")
    m, canonical, digest_hex = hash_record(NEW_RECORD)
    print(f"\n    Canonical string : '{canonical}'")
    print(f"    MD5 hex digest   : {digest_hex}")
    print(f"    m (decimal)      : {m}")
    input("\n  Press Enter to sign with Inventory A's private key...")

    step(3, "Signing: s = m^d mod n")
    bundle = proposer.sign_record(NEW_RECORD)
    print(f"\n    d (private key)  : {proposer.keys['d']}")
    print(f"    n (modulus)      : {proposer.keys['n']}")
    print(f"\n    Signature s      : {bundle['signature']}")
    print(f"\n  ✔  Signed bundle ready to broadcast: {{ record, s }}")
    input("\n  Press Enter to continue to verification...")

    return bundle


# Phase 3 — Task 1: Verification by peers
def phase_verification(nodes: dict, proposer_id: str, bundle: dict):
    banner("PHASE 3 — TASK 1: Signature Verification by Peer Nodes")
    print(f"""
  Inventory A broadcasts {{ record, signature }} to B, C, and D.
  Each peer independently verifies using A's PUBLIC key (e, n):

    Step 1 : Re-hash the received record  →  m_check = MD5(record)
    Step 2 : Recover hash from signature  →  m'      = s^e mod n
    Step 3 : Compare                      →  valid if m' == m_check

  Importantly: each node re-computes the hash itself to detect tampering.
""")

    for node_id, node in nodes.items():
        if node_id == proposer_id:
            continue

        section(f"Inventory {node_id} verifying Inventory A's signature")

        # Show the re-hash
        m_check, _, _ = hash_record(bundle["record"])
        print(f"  Re-computed hash (m_check) : {m_check}")

        # Show the signature recovery
        e, n = bundle["public_key"]
        m_recovered = pow(bundle["signature"], e, n)
        print(f"  Recovered from sig (m')    : {m_recovered}")

        match = m_recovered == m_check
        print(f"\n  m' == m_check ?  →  {'✔  MATCH — signature VALID' if match else '✘  MISMATCH — signature INVALID'}")
        input("\n  Press Enter to check next node...")


# Phase 4 — Task 2: Consensus
def phase_consensus(nodes: dict, proposer: InventoryNode, bundle: dict):
    banner("PHASE 4 — TASK 2: Consensus Protocol")
    print(f"""
  MECHANISM: Simplified Majority Vote (BFT-inspired)

  Justification for this scenario:
    • 4 nodes, all pre-identified (permissioned DLT — not open/public).
    • BFT threshold:  n ≥ 3f + 1  →  4 ≥ 3(1) + 1  ✓  (tolerates 1 fault)
    • Requires {ACCEPT_THRESHOLD}/{TOTAL_NODES} votes to accept a record.
    • Provides fast finality without mining (suits inventory use case).
    • Trade-off vs PoW: PoW is energy-intensive and slow — unsuitable for
      a small private system. PoS needs staking infrastructure, also overkill.

  Protocol steps:
    1. Proposer (A) broadcasts the signed record to all nodes.
    2. Each node verifies the signature and casts ACCEPT or REJECT.
    3. Votes are tallied. If ≥ {ACCEPT_THRESHOLD} accept → consensus reached.
    4. All nodes store the record locally upon successful consensus.
""")

    input("  Press Enter to run the consensus vote...")

    result = run_consensus(proposer, nodes, bundle)

    section("Vote Results")
    for node_id, vote in result["votes"].items():
        label = "ACCEPT ✔" if vote else "REJECT ✘"
        role  = " (proposer)" if node_id == proposer.node_id else ""
        print(f"  Inventory {node_id}{role:12s}  →  {label}")

    print(f"\n  Accept count : {result['accept_count']} / {TOTAL_NODES}")
    print(f"  Threshold    : {ACCEPT_THRESHOLD} / {TOTAL_NODES}")

    if result["consensus_reached"]:
        print(f"\n  ✔  CONSENSUS REACHED — record will be stored on all nodes.")
        input("\n  Press Enter to store the record on all nodes...")

        for node_id, node in nodes.items():
            node.store_record(NEW_RECORD)
            print(f"  ✔  Inventory {node_id}: record stored  →  {node.data_file}")
    else:
        print(f"\n  ✘  CONSENSUS FAILED — record rejected by the network.")

    return result["consensus_reached"]


# Phase 5 — Final state
def phase_final_state(nodes: dict):
    banner("PHASE 5 — Final Inventory Records (All Nodes)")
    print("\n  Record 004 has been appended to every node's local ledger.\n")
    for node_id, node in nodes.items():
        print(f"\n  Inventory {node_id}:")
        node.display_records()


# Entry point
def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))

    print("\n" + "█" * 70)
    print("  INTE2627 — Assignment 2, Part 1: Secure Record Insertion")
    print("  Tasks 1 & 2: RSA Digital Signatures + Consensus Protocol")
    print("█" * 70)
    print("""
  System Overview:
    • 4 inventory nodes (A, B, C, D) each hold a replicated ledger.
    • A new record from Inventory A must be authenticated (Task 1)
      and agreed upon (Task 2) before being stored on all nodes.
    • All cryptographic operations are implemented from scratch.
""")
    input("  Press Enter to begin...\n")

    #Initialise all 4 nodes
    print("  Initialising inventory nodes...")
    nodes = {nid: InventoryNode(nid) for nid in ["A", "B", "C", "D"]}
    proposer = nodes["A"]

    #Run each phase
    phase_key_generation(nodes)
    phase_show_initial_state(nodes)
    bundle = phase_signing(proposer)
    phase_verification(nodes, proposer.node_id, bundle)
    success = phase_consensus(nodes, proposer, bundle)

    if success:
        phase_final_state(nodes)

    banner("PART 1 COMPLETE")
    print("""
  Summary:
    Task 1 — RSA Digital Signature:
      ✔  RSA key pairs derived from hardcoded p, q, e for all 4 nodes.
      ✔  New record hashed with MD5 (hex → decimal integer m).
      ✔  Signature computed: s = m^d mod n  (using Inventory A's private key).
      ✔  Peers verified: m' = s^e mod n  →  m' == m confirms authenticity.

    Task 2 — Consensus Protocol:
      ✔  Simplified majority vote (BFT-inspired, threshold = 3/4).
      ✔  All nodes cast votes based on independent signature verification.
      ✔  Record stored on all 4 nodes upon successful consensus.
      ✔  Local records persisted to data/inventory_X.json files.
""")


if __name__ == "__main__":
    main()