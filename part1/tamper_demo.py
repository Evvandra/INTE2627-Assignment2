# Shows that digital signatures detect tampering
# Scenario:
# 1. Inventory A signs a record
# 2. An attacker modifies the record in transit
# 3. Inventory B attempts to verify the tampered bundle -> should FAIL
# 4. Then verifies the original bundle → should PASS
# This demonstrates the integrity of digital signatures

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))
os.chdir(os.path.dirname(os.path.abspath(__file__)))

from inventory_node import InventoryNode
from keys_config import NEW_RECORD
import copy


def banner(title):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


def main():
    banner("TAMPER DETECTION DEMO — Digital Signature Integrity")
    print("""
  This demo shows that RSA signatures immediately detect any modification
  to a record after it has been signed.
""")

    node_a = InventoryNode("A")
    node_b = InventoryNode("B")

    # Warehouse A signs a valid record
    print("  [Step 1] Inventory A signs record 004...")
    bundle = node_a.sign_record(NEW_RECORD)
    print(f"    Record     : {bundle['record']}")
    print(f"    Hash m     : {bundle['m']}")
    print(f"    Signature  : {bundle['signature']}")

    # Attacker modifies the record
    print("\n  [Step 2] Attacker intercepts and changes quantity from 12 to 999...")
    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["record"]["quantity"] = 999
    print(f"    Tampered record : {tampered_bundle['record']}")

    # Warehouse B verifies tampered bundle
    print("\n  [Step 3] Inventory B verifies the TAMPERED bundle...")
    result_tampered = node_b.verify_signature(tampered_bundle)
    print(f"    Verification result : {'✔ VALID' if result_tampered else '✘ INVALID — TAMPERING DETECTED!'}")

    # Warehouse B verifies original bundle 
    print("\n  [Step 4] Inventory B verifies the ORIGINAL bundle...")
    result_original = node_b.verify_signature(bundle)
    print(f"    Verification result : {'✔ VALID — signature authentic' if result_original else '✘ INVALID'}")

    print("""
  Conclusion:
    • The tampered record produced a different MD5 hash.
    • m' recovered from the signature no longer matched the new hash.
    • The signature is mathematically bound to the EXACT original content.
    • This is the INTEGRITY guarantee of RSA digital signatures.
""")


if __name__ == "__main__":
    main()
