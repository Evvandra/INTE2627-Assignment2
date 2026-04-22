# Represents a single inventory node in the distributed system.
# Each node has:
#   - Its own RSA key pair (derived from keys_config.py)
#   - Its own local copy of inventory records (stored as a list)
#   - Ability to sign a new record and verify others' signatures

import json
import os
from rsa_crypto import derive_rsa_keys, hash_record, rsa_sign, rsa_verify
from keys_config import INVENTORY_KEYS, INITIAL_RECORDS


class InventoryNode:
    # Represents one warehouse node and manage its local records and crytographic operations

    def __init__(self, node_id: str):
        self.node_id = node_id

        #derive RSA keys from the hardcoded parameters
        params = INVENTORY_KEYS[node_id]
        self.keys = derive_rsa_keys(params["p"], params["q"], params["e"])

        #load initial records
        self.records = list(INITIAL_RECORDS[node_id])  # deep copy

        #data file path (simulates local persistent storage)
        os.makedirs("data", exist_ok=True)
        self.data_file = f"data/inventory_{node_id}.json"
        self._save_records()

    #public key (e, n)  — shared with other nodes for verification
    @property
    def public_key(self) -> tuple:
        return (self.keys["e"], self.keys["n"])

    #sign a new record  (only this node's own private key is used)
    def sign_record(self, record: dict) -> dict:
        m, canonical, digest_hex = hash_record(record) #convert the record into number
        s = rsa_sign(m, self.keys["d"], self.keys["n"]) #sign it -> s = m^d mod n
        return {
            "record": record,
            "canonical": canonical,
            "digest_hex": digest_hex,
            "m": m,
            "signature": s,
            "signer": self.node_id,
            "public_key": self.public_key,
        }

    #verify a signature bundle received from another node
    def verify_signature(self, bundle: dict) -> bool:
        #re-hash the record independently
        m_check, _, _ = hash_record(bundle["record"])

        #confirm the hash in the bundle matches our own computation
        if m_check != bundle["m"]:
            return False

        #verify the signature using the signer's public key
        e, n = bundle["public_key"]
        return rsa_verify(bundle["signature"], e, n, bundle["m"])

    #store an accepted record locally
    def store_record(self, record: dict):
        self.records.append(record)
        self._save_records()

    #persist records to a JSON file
    def _save_records(self):
        with open(self.data_file, "w") as f:
            json.dump(self.records, f, indent=2)
  
    #display all local records
    def display_records(self):
        print(f"\n  {'Item ID':<10} {'Qty':<8} {'Price':<10} {'Location'}")
        print(f"  {'-'*40}")
        for r in self.records:
            print(f"  {r['item_id']:<10} {r['quantity']:<8} {r['price']:<10} {r['location']}")


