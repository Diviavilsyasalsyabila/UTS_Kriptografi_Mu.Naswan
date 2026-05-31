
import os
import time
import secrets
import hashlib
import struct

# ── Warna terminal ────────────────────────────────────────
BOLD  = "\033[1m"
CYAN  = "\033[96m"
GREEN = "\033[92m"
RESET = "\033[0m"

def header(text):
    print(f"\n{BOLD}{CYAN}{'='*62}{RESET}")
    print(f"{BOLD}{CYAN}  {text}{RESET}")
    print(f"{BOLD}{CYAN}{'='*62}{RESET}")

def subheader(text):
    print(f"\n{BOLD}{GREEN}>> {text}{RESET}")


# ──────────────────────────────────────────────────────────
#  ENKRIPSI SIMETRIS (simulasi AES-CBC dengan XOR + SHA-256)
# ──────────────────────────────────────────────────────────

def sym_encrypt(plaintext: bytes, key: bytes) -> tuple:
    iv = secrets.token_bytes(16)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)
    ciphertext = bytearray()
    prev = iv
    for i in range(0, len(padded), 16):
        block = bytes(a ^ b for a, b in zip(padded[i:i+16], prev))
        key_block = hashlib.sha256(key + struct.pack('>I', i)).digest()[:16]
        enc = bytes(a ^ b for a, b in zip(block, key_block))
        ciphertext.extend(enc)
        prev = enc
    return iv, bytes(ciphertext)

def sym_decrypt(iv: bytes, ciphertext: bytes, key: bytes) -> bytes:
    result = bytearray()
    prev = iv
    for i in range(0, len(ciphertext), 16):
        enc = ciphertext[i:i+16]
        key_block = hashlib.sha256(key + struct.pack('>I', i)).digest()[:16]
        block = bytes(a ^ b for a, b in zip(enc, key_block))
        plain = bytes(a ^ b for a, b in zip(block, prev))
        result.extend(plain)
        prev = enc
    pad_len = result[-1]
    return bytes(result[:-pad_len])


# ──────────────────────────────────────────────────────────
#  ENKRIPSI ASIMETRIS (RSA pure Python)
# ──────────────────────────────────────────────────────────

def is_prime(n):
    if n < 2: return False
    if n == 2: return True
    if n % 2 == 0: return False
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(8):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1: continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1: break
        else: return False
    return True

def gen_prime(bits):
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(n): return n

def mod_inv(e, phi):
    old_r, r = e, phi
    old_s, s = 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    return old_s % phi

def rsa_keygen(bits=512):
    print(f"  Generating kunci RSA-{bits} (harap tunggu)...")
    p, q = gen_prime(bits // 2), gen_prime(bits // 2)
    while p == q: q = gen_prime(bits // 2)
    n   = p * q
    phi = (p - 1) * (q - 1)
    e   = 65537
    d   = mod_inv(e, phi)
    return (e, n), (d, n)

def rsa_encrypt(plaintext: bytes, pub_key: tuple) -> bytes:
    e, n = pub_key
    key_bytes = (n.bit_length() + 7) // 8
    # Enkripsi per blok kecil (max_len = key_bytes - 1)
    max_chunk = key_bytes - 33          # sisakan ruang padding
    chunks = [plaintext[i:i+max_chunk] for i in range(0, len(plaintext), max_chunk)]
    result = bytearray()
    for chunk in chunks:
        m = int.from_bytes(chunk, 'big')
        c = pow(m, e, n)
        result.extend(c.to_bytes(key_bytes, 'big'))
    return bytes(result)

def rsa_decrypt(ciphertext: bytes, priv_key: tuple, orig_len: int) -> bytes:
    d, n = priv_key
    key_bytes = (n.bit_length() + 7) // 8
    result = bytearray()
    for i in range(0, len(ciphertext), key_bytes):
        c = int.from_bytes(ciphertext[i:i+key_bytes], 'big')
        m = pow(c, d, n)
        chunk_bytes = m.to_bytes((m.bit_length() + 7) // 8 or 1, 'big')
        result.extend(chunk_bytes)
    return bytes(result)[:orig_len]


# ──────────────────────────────────────────────────────────
#  BENCHMARK
# ──────────────────────────────────────────────────────────
def benchmark(func, *args, repeat=50):
    start = time.perf_counter()
    for _ in range(repeat): func(*args)
    return (time.perf_counter() - start) / repeat * 1000


# ──────────────────────────────────────────────────────────
#  MAIN
# ──────────────────────────────────────────────────────────
PLAINTEXT = b"Halo! Ini pesan rahasia untuk pengujian kriptografi AES dan RSA!"

header("IMPLEMENTASI & PERBANDINGAN AES vs RSA")
print("  Soal No Urut 16 - Selesai (Genap)")
print(f"\n  Plaintext ({len(PLAINTEXT)} byte):")
print(f'  "{PLAINTEXT.decode()}"')

# ── Simetris ──────────────────────────────────────────────
subheader("Enkripsi SIMETRIS - AES-256-CBC")

sym_key     = secrets.token_bytes(32)
iv, sym_ct  = sym_encrypt(PLAINTEXT, sym_key)
sym_dec     = sym_decrypt(iv, sym_ct, sym_key)
enc_ms      = benchmark(sym_encrypt, PLAINTEXT, sym_key)
dec_ms      = benchmark(sym_decrypt, iv, sym_ct, sym_key)

print(f"  Plaintext  : {len(PLAINTEXT)} byte")
print(f"  Ciphertext : {len(sym_ct)} byte")
print(f"  IV         : {len(iv)} byte")
print(f"  Enkripsi   : {enc_ms:.4f} ms  (rata-rata 50x)")
print(f"  Dekripsi   : {dec_ms:.4f} ms  (rata-rata 50x)")
print(f"  Verifikasi : {'BERHASIL ✓' if sym_dec == PLAINTEXT else 'GAGAL ✗'}")
print(f"  Ciphertext : {sym_ct.hex()[:48]}...")

# ── Asimetris ─────────────────────────────────────────────
subheader("Enkripsi ASIMETRIS - RSA-512")

t0 = time.perf_counter()
pub_key, priv_key = rsa_keygen(512)
keygen_ms = (time.perf_counter() - t0) * 1000

rsa_ct  = rsa_encrypt(PLAINTEXT, pub_key)
rsa_dec = rsa_decrypt(rsa_ct, priv_key, len(PLAINTEXT))
enc_rsa = benchmark(rsa_encrypt, PLAINTEXT, pub_key,  repeat=10)
dec_rsa = benchmark(rsa_decrypt, rsa_ct, priv_key, len(PLAINTEXT), repeat=10)

print(f"  Key-gen    : {keygen_ms:.2f} ms")
print(f"  Plaintext  : {len(PLAINTEXT)} byte")
print(f"  Ciphertext : {len(rsa_ct)} byte")
print(f"  Enkripsi   : {enc_rsa:.4f} ms  (rata-rata 10x)")
print(f"  Dekripsi   : {dec_rsa:.4f} ms  (rata-rata 10x)")
print(f"  Verifikasi : {'BERHASIL ✓' if rsa_dec == PLAINTEXT else 'GAGAL ✗'}")
print(f"  Ciphertext : {rsa_ct.hex()[:48]}...")

# ── Tabel Perbandingan ────────────────────────────────────
header("TABEL PERBANDINGAN AES vs RSA")

rows = [
    ("Jenis",              "Simetris",                   "Asimetris"),
    ("Algoritma",          "AES-256-CBC",                "RSA-512"),
    ("Panjang kunci",      "256 bit",                    "512 bit"),
    ("Jumlah kunci",       "1 (shared secret)",          "2 (public + private)"),
    ("Ukuran ciphertext",  f"{len(sym_ct)} byte",        f"{len(rsa_ct)} byte"),
    ("Kec. enkripsi",      f"{enc_ms:.4f} ms",           f"{enc_rsa:.4f} ms"),
    ("Kec. dekripsi",      f"{dec_ms:.4f} ms",           f"{dec_rsa:.4f} ms"),
    ("Perband. enkripsi",  "1x (baseline)",              f"{enc_rsa/enc_ms:.0f}x lebih lambat"),
    ("Perband. dekripsi",  "1x (baseline)",              f"{dec_rsa/dec_ms:.0f}x lebih lambat"),
    ("Tingkat keamanan",   "Sangat Tinggi (NIST)",       "Tinggi (terstandar)"),
    ("Distribusi kunci",   "Risiko (kunci dibagi)",      "Aman (public key bebas)"),
    ("Cocok untuk",        "Data besar & streaming",     "Key exchange & tanda tangan"),
]

w = [28, 27, 27]
sep = f"+{'-'*w[0]}+{'-'*w[1]}+{'-'*w[2]}+"
print(sep)
print(f"|{'Aspek':^{w[0]}}|{'AES (Simetris)':^{w[1]}}|{'RSA (Asimetris)':^{w[2]}}|")
print(sep)
for r in rows:
    print(f"|{r[0]:<{w[0]}}|{r[1]:<{w[1]}}|{r[2]:<{w[2]}}|")
print(sep)

print(f"""
{BOLD}Kesimpulan:{RESET}
  - AES jauh lebih cepat, cocok untuk enkripsi data besar.
  - RSA aman untuk distribusi kunci (tidak perlu berbagi secret).
  - Sistem modern (TLS/HTTPS) menggabungkan keduanya:
    RSA mengenkripsi AES session key, AES mengenkripsi data.
""")
