# a web UI for demonstrating Task 1, 2, 3

import os
import sys
sys.path.insert(0, os.path.dirname(__file__))
os.chdir(os.path.dirname(os.path.abspath(__file__)))

from flask import Flask, render_template, request, jsonify
from inventory_node import InventoryNode
from consensus import run_consensus, ACCEPT_THRESHOLD, TOTAL_NODES
from rsa_crypto import hash_record
from keys_config import INVENTORY_KEYS

app = Flask(__name__)

# Initialise all 4 nodes at startup
nodes = {nid: InventoryNode(nid) for nid in ["A", "B", "C", "D"]}


@app.route("/")
def index():
    #Serve the main UI page
    #Pass current records of all nodes to the template
    all_records = {nid: node.records for nid, node in nodes.items()}
    return render_template("index.html", all_records=all_records)


@app.route("/get_keys/<node_id>")
def get_keys(node_id):
    #Return the public and private key info for a selected node
    if node_id not in nodes:
        return jsonify({"error": "Invalid node"}), 400
    node = nodes[node_id]
    k = node.keys
    return jsonify({
        "node_id":  node_id,
        "p":        str(k["p"]),
        "q":        str(k["q"]),
        "e":        str(k["e"]),
        "n":        str(k["n"]),
        "phi_n":    str(k["phi_n"]),
        "d":        str(k["d"]),
    })


@app.route("/submit", methods=["POST"])
def submit():
    data = request.get_json()

    # Validate input
    proposer_id = data.get("node_id")
    if proposer_id not in nodes:
        return jsonify({"error": "Invalid node selected"}), 400

    try:
        record = {
            "item_id":  data["item_id"].strip(),
            "quantity": int(data["quantity"]),
            "price":    int(data["price"]),
            "location": data["location"].strip().upper(),
        }
    except (KeyError, ValueError) as ex:
        return jsonify({"error": f"Invalid record data: {ex}"}), 400

    proposer = nodes[proposer_id]
    steps = []

    # Step 1: Key information 
    k = proposer.keys
    steps.append({
        "title": f"Step 1 — RSA Key Information for Inventory {proposer_id}",
        "type":  "keys",
        "data": {
            "p":     str(k["p"]),
            "q":     str(k["q"]),
            "e":     str(k["e"]),
            "n":     str(k["n"]),
            "phi_n": str(k["phi_n"]),
            "d":     str(k["d"]),
            "public_key":  f"(e={k['e']}, n={k['n']})",
            "private_key": f"(d={k['d']}, n={k['n']})",
        }
    })

    # Step 2: Hash the record
    m, canonical, digest_hex = hash_record(record)
    steps.append({
        "title": "Step 2 — Hashing the Record (MD5)",
        "type":  "hash",
        "data": {
            "record":      str(record),
            "canonical":   canonical,
            "digest_hex":  digest_hex,
            "m":           str(m),
        }
    })

    # Step 3: Sign the record 
    bundle = proposer.sign_record(record)
    steps.append({
        "title": f"Step 3 — Signing the Record (Inventory {proposer_id})",
        "type":  "sign",
        "data": {
            "signer":      proposer_id,
            "private_key": f"d = {k['d']}",
            "n":           str(k["n"]),
            "m":           str(m),
            "formula":     "s = m^d mod n",
            "signature":   str(bundle["signature"]),
        }
    })

    # Step 4: Verification by each peer
    verification_results = []
    for node_id, node in nodes.items():
        if node_id == proposer_id:
            continue
        # Re-hash independently
        m_check, _, _ = hash_record(bundle["record"])
        # Recover from signature
        e_pub, n_pub = bundle["public_key"]
        m_recovered = pow(bundle["signature"], e_pub, n_pub)
        # Compare
        hash_match = (m_check == bundle["m"])
        sig_valid  = (m_recovered == m_check)

        verification_results.append({
            "node_id":     node_id,
            "public_key":  f"(e={e_pub}, n={n_pub})",
            "m_check":     str(m_check),
            "m_recovered": str(m_recovered),
            "hash_match":  hash_match,
            "sig_valid":   sig_valid,
        })

    steps.append({
        "title": "Step 4 — Signature Verification by Peer Nodes",
        "type":  "verify",
        "data":  verification_results,
    })

    # Step 5: Consensus vote
    result = run_consensus(proposer, nodes, bundle)
    steps.append({
        "title": "Step 5 — Consensus Vote",
        "type":  "consensus",
        "data": {
            "votes":             {k: v for k, v in result["votes"].items()},
            "accept_count":      result["accept_count"],
            "reject_count":      result["reject_count"],
            "threshold":         ACCEPT_THRESHOLD,
            "total":             TOTAL_NODES,
            "consensus_reached": result["consensus_reached"],
        }
    })

    #Step 6: Store if consensus reached
    stored = []
    if result["consensus_reached"]:
        for node_id, node in nodes.items():
            node.store_record(record)
            stored.append(node_id)

    steps.append({
        "title": "Step 6 — Record Storage",
        "type":  "store",
        "data": {
            "consensus_reached": result["consensus_reached"],
            "stored_on":         stored,
            "record":            record,
        }
    })

    # Return updated records for all nodes
    all_records = {nid: node.records for nid, node in nodes.items()}

    return jsonify({
        "success": True,
        "steps":   steps,
        "all_records": all_records,
    })


@app.route("/reset", methods=["POST"])
def reset():
    #Reset all nodes to their initial state.
    global nodes
    nodes = {nid: InventoryNode(nid) for nid in ["A", "B", "C", "D"]}
    all_records = {nid: node.records for nid, node in nodes.items()}
    return jsonify({"success": True, "all_records": all_records})


if __name__ == "__main__":
    app.run(debug=True, port=5000)
