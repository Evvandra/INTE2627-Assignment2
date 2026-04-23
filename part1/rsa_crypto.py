import hashlib


def mod_inverse(a: int, m: int) -> int:
    # Use extended euclidean algorithm to find modular inverse
    # Returns x such that (a * x) ≡ 1 (mod m)
    if m == 1:
        return 0
    m0, x0, x1 = m, 0, 1
    a = a % m
    while a > 1:
        q = a // m
        m, a = a % m, m
        x0, x1 = x1 - q * x0, x0
    if x1 < 0:
        x1 += m0
    return x1 

# RSA key derivation
# Given p, q, e  →  returns full key dict
def derive_rsa_keys(p: int, q: int, e: int) -> dict:
    # Step 1: Compute the modulus
    n = p * q 
    # Step 2: Compute Euler's totient
    phi_n = (p - 1) * (q - 1) 
    # Step 3: Compute the private key d
    # d is the modular inverse of e modulo phi_n -> d * e = 1 mod phi_n
    d = mod_inverse(e, phi_n)
    return {"p": p, "q": q, "n": n, "phi_n": phi_n, "e": e, "d": d}


# Hashing a record
def hash_record(record: dict) -> int:
    #convert the record into a number 
    canonical = f"{record['item_id']}|{record['quantity']}|{record['price']}|{record['location']}"
    digest_hex = hashlib.md5(canonical.encode()).hexdigest()
    m = int(digest_hex, 16)   # hex → decimal integer
    return m, canonical, digest_hex


# RSA Signing  (Task 1 — signing step)
# s = m^d mod n
def rsa_sign(m: int, d: int, n: int) -> int:
    #Inventory A sign the message and locks it using their private key(d)
    return pow(m, d, n) 


# RSA Verification
# m' = s^e mod n   →   valid if m' == m
def rsa_verify(s: int, e: int, n: int, m_expected: int) -> bool:
   #verifying that other warehouse open the message with A's public key
    m_recovered = pow(s, e, n)
    return m_recovered == m_expected


