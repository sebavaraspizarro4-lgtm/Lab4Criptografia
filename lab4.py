from Crypto.Cipher import DES, DES3, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import binascii

# ─── Ajuste de clave ───────────────────────────────────────────────
def adjust_key(key_bytes, required_size):
    if len(key_bytes) < required_size:
        extra = get_random_bytes(required_size - len(key_bytes))
        key_bytes += extra
        print(f"  [!] Clave corta, se completó con bytes aleatorios.")
    elif len(key_bytes) > required_size:
        key_bytes = key_bytes[:required_size]
        print(f"  [!] Clave larga, se truncó.")
    return key_bytes

def adjust_iv(iv_bytes, required_size):
    if len(iv_bytes) < required_size:
        extra = get_random_bytes(required_size - len(iv_bytes))
        iv_bytes += extra
    elif len(iv_bytes) > required_size:
        iv_bytes = iv_bytes[:required_size]
    return iv_bytes

# ─── DES ───────────────────────────────────────────────────────────
def cifrar_des(plaintext, key, iv):
    key = adjust_key(key, DES.key_size)           # 8 bytes
    iv  = adjust_iv(iv,  DES.block_size)          # 8 bytes
    print(f"  Clave final DES:  {key.hex()}")
    cipher = DES.new(key, DES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext, DES.block_size))
    print(f"  Cifrado (hex):    {ct.hex()}")
    return ct, key, iv

def descifrar_des(ciphertext, key, iv):
    cipher = DES.new(key, DES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ciphertext), DES.block_size)
    print(f"  Descifrado:       {pt.decode()}")
    return pt

# ─── AES-256 ───────────────────────────────────────────────────────
def cifrar_aes256(plaintext, key, iv):
    key = adjust_key(key, 32)                     # 32 bytes
    iv  = adjust_iv(iv,  AES.block_size)          # 16 bytes
    print(f"  Clave final AES:  {key.hex()}")
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext, AES.block_size))
    print(f"  Cifrado (hex):    {ct.hex()}")
    return ct, key, iv

def descifrar_aes256(ciphertext, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ciphertext), AES.block_size)
    print(f"  Descifrado:       {pt.decode()}")
    return pt

# ─── 3DES ──────────────────────────────────────────────────────────
def cifrar_3des(plaintext, key, iv):
    key = adjust_key(key, 24)                     # 24 bytes
    # 3DES requiere que los subclaveses no sean iguales
    try:
        DES3.adjust_key_parity(key)
    except ValueError:
        key = get_random_bytes(24)
    iv  = adjust_iv(iv, DES3.block_size)          # 8 bytes
    print(f"  Clave final 3DES: {key.hex()}")
    cipher = DES3.new(key, DES3.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext, DES3.block_size))
    print(f"  Cifrado (hex):    {ct.hex()}")
    return ct, key, iv

def descifrar_3des(ciphertext, key, iv):
    cipher = DES3.new(key, DES3.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ciphertext), DES3.block_size)
    print(f"  Descifrado:       {pt.decode()}")
    return pt

# ─── Main ──────────────────────────────────────────────────────────
def main():
    print("=" * 55)
    print("   Cifrado Simétrico: DES | AES-256 | 3DES (modo CBC)")
    print("=" * 55)

    texto = input("\nTexto a cifrar: ").encode()
    key_input = input("Clave (texto):  ").encode()
    iv_input  = input("IV    (texto):  ").encode()

    # ── DES ──
    print("\n--- DES ---")
    ct_des, k_des, iv_des = cifrar_des(texto, bytearray(key_input), bytearray(iv_input))
    descifrar_des(ct_des, k_des, iv_des)

    # ── AES-256 ──
    print("\n--- AES-256 ---")
    ct_aes, k_aes, iv_aes = cifrar_aes256(texto, bytearray(key_input), bytearray(iv_input))
    descifrar_aes256(ct_aes, k_aes, iv_aes)

    # ── 3DES ──
    print("\n--- 3DES ---")
    ct_3des, k_3des, iv_3des = cifrar_3des(texto, bytearray(key_input), bytearray(iv_input))
    descifrar_3des(ct_3des, k_3des, iv_3des)

if __name__ == "__main__":
    main()
