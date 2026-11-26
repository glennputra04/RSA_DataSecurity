import argparse
import hashlib
import secrets


# ===== Matematika dasar =====

def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int):
    """Mengembalikan (g, x, y) dengan a*x + b*y = g."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def mod_inverse(e: int, phi: int) -> int:
    g, x, _ = extended_gcd(e, phi)
    if g != 1:
        raise ValueError("e dan phi tidak relatif prima")
    return x % phi


def mod_pow(base: int, exp: int, mod: int) -> int:
    """Square-and-multiply."""
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result


# ===== Bilangan prima =====

SMALL_PRIMES = [p for p in range(3, 1000, 2)
                if all(p % d for d in range(3, int(p ** 0.5) + 1, 2))]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Uji Miller-Rabin."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = mod_pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = mod_pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


# ===== Generate key =====

def generate_keypair(bits: int = 2048, e: int = 65537, verbose: bool = False):
    """Mengembalikan (public_key, private_key) = ((e, n), (d, n))."""
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            break

    n = p * q
    d = mod_inverse(e, phi)

    if verbose:
        print(f"  p      = {short(p)}")
        print(f"  q      = {short(q)}")
        print(f"  n      = {short(n)}  ({n.bit_length()} bit)")
        print(f"  phi(n) = {short(phi)}")
        print(f"  e      = {e}")
        print(f"  d      = {short(d)}")
        print(f"  cek (e*d) mod phi = {(e * d) % phi}")

    return (e, n), (d, n)


# ===== Konversi teks <-> bilangan =====

def text_to_int(text: str) -> int:
    return int.from_bytes(text.encode("utf-8"), "big")


def int_to_text(value: int) -> str:
    length = (value.bit_length() + 7) // 8
    return value.to_bytes(length, "big").decode("utf-8")


# ===== Enkripsi & dekripsi (Confidentiality)=====

def encrypt(message: str, public_key) -> int:
    e, n = public_key
    m = text_to_int(message)
    if m >= n:
        raise ValueError("Pesan terlalu panjang untuk ukuran kunci ini")
    return mod_pow(m, e, n)


def decrypt(ciphertext: int, private_key) -> str:
    d, n = private_key
    return int_to_text(mod_pow(ciphertext, d, n))


# ===== Tanda tangan digital (Authenticity) =====

def hash_message(message: str, n: int) -> int:
    digest = hashlib.sha256(message.encode("utf-8")).digest()
    return int.from_bytes(digest, "big") % n


def sign(message: str, private_key) -> int:
    d, n = private_key
    return mod_pow(hash_message(message, n), d, n)


def verify(message: str, signature: int, public_key) -> bool:
    e, n = public_key
    return mod_pow(signature, e, n) == hash_message(message, n)


# ===== Demo =====

def short(x: int, keep: int = 20) -> str:
    s = str(x)
    return s if len(s) <= 2 * keep else f"{s[:keep]}...{s[-keep:]} ({len(s)} digit)"


def line(title: str = ""):
    print("\n" + "=" * 70)
    if title:
        print(title)
        print("=" * 70)


def status(ok: bool, gagal: str = "TIDAK VALID") -> str:
    return "VALID" if ok else gagal


def toy_demo():
    line("DEMO ANGKA KECIL (untuk penjelasan konsep)")
    p, q, e = 61, 53, 17
    n = p * q
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    print(f"p = {p}, q = {q}")
    print(f"n = p*q = {n}")
    print(f"phi(n) = (p-1)(q-1) = {phi}")
    print(f"e = {e}  (gcd({e}, {phi}) = {gcd(e, phi)})")
    print(f"d = e^-1 mod phi = {d}   -> cek: ({e}*{d}) mod {phi} = {(e * d) % phi}")
    print(f"Public key  = (e={e}, n={n})")
    print(f"Private key = (d={d}, n={n})")

    m = 65
    c = mod_pow(m, e, n)
    m2 = mod_pow(c, d, n)
    print(f"\nPlaintext  M = {m}  (huruf 'A' dalam ASCII)")
    print(f"Enkripsi   C = {m}^{e} mod {n} = {c}")
    print(f"Dekripsi   M = {c}^{d} mod {n} = {m2}  -> '{chr(m2)}'")


def full_demo(bits: int):
    line(f"LANGKAH 1 - GENERATE KEY ({bits}-bit)")
    print("Kunci Alice:")
    alice_pub, alice_priv = generate_keypair(bits, verbose=True)
    print("\nKunci Bob:")
    bob_pub, bob_priv = generate_keypair(bits, verbose=True)

    line("LANGKAH 2 - CONFIDENTIALITY (Alice -> Bob)")
    pesan = "Nilai UAS Kriptografi: A. Jangan disebar!"
    c = encrypt(pesan, bob_pub)
    print(f"Pesan asli Alice     : {pesan}")
    print("Dienkripsi dg PUBLIC key Bob")
    print(f"Ciphertext           : {short(c)}")
    print("Bob dekripsi dg PRIVATE key Bob")
    print(f"Hasil dekripsi Bob   : {decrypt(c, bob_priv)}")

    print("\nEve (penyadap) mencoba dekripsi dg kunci privat miliknya sendiri:")
    _, eve_priv = generate_keypair(bits)
    try:
        hasil_eve = decrypt(c, eve_priv)
    except (UnicodeDecodeError, OverflowError):
        hasil_eve = "<GAGAL - hasilnya bukan teks yang valid>"
    print(f"Hasil Eve            : {hasil_eve}")

    line("LANGKAH 3 - AUTHENTICITY (tanda tangan Alice)")
    pengumuman = "Saya, Alice, menyetujui transfer Rp 1.000.000 ke Bob."
    s = sign(pengumuman, alice_priv)
    print(f"Pesan                : {pengumuman}")
    print(f"Hash SHA-256         : {hashlib.sha256(pengumuman.encode()).hexdigest()}")
    print("Ditandatangani dg PRIVATE key Alice")
    print(f"Signature            : {short(s)}")
    print(f"Bob verifikasi dg PUBLIC key Alice -> {status(verify(pengumuman, s, alice_pub))}")

    palsu = pengumuman.replace("1.000.000", "9.000.000")
    print(f"\nPesan diubah Eve     : {palsu}")
    print(f"Verifikasi           -> "
          f"{status(verify(palsu, s, alice_pub), 'TIDAK VALID (pesan sudah diubah!)')}")

    s_eve = sign(pengumuman, eve_priv)
    print("\nEve memalsukan tanda tangan dg kunci privatnya sendiri")
    print(f"Verifikasi dg PUBLIC key Alice -> "
          f"{status(verify(pengumuman, s_eve, alice_pub), 'TIDAK VALID (bukan tanda tangan Alice!)')}")

    line("LANGKAH 4 - CONFIDENTIALITY + AUTHENTICITY sekaligus")
    rahasia = "Kode akses lab: 7741"
    s2 = sign(rahasia, alice_priv)
    c2 = encrypt(rahasia, bob_pub)
    print("Alice: tanda tangan dg PRIVATE Alice, enkripsi dg PUBLIC Bob")
    print(f"Dikirim: ciphertext={short(c2, 12)}, signature={short(s2, 12)}")
    terima = decrypt(c2, bob_priv)
    print(f"Bob: dekripsi -> '{terima}', verifikasi -> {status(verify(terima, s2, alice_pub))}")
    print()


def interactive(bits: int):
    line("MODE INTERAKTIF")
    pub, priv = generate_keypair(bits, verbose=True)
    msg = input("\nMasukkan pesan: ")
    c = encrypt(msg, pub)
    s = sign(msg, priv)
    print(f"Ciphertext : {short(c)}")
    print(f"Dekripsi   : {decrypt(c, priv)}")
    print(f"Signature  : {short(s)}")
    print(f"Verifikasi : {status(verify(msg, s, pub))}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Demo algoritma RSA dari nol")
    parser.add_argument("--bits", type=int, default=1024, help="ukuran modulus n (default 1024)")
    parser.add_argument("--toy", action="store_true", help="hanya demo angka kecil")
    parser.add_argument("--interactive", action="store_true", help="masukkan pesan sendiri")
    args = parser.parse_args()

    if args.toy:
        toy_demo()
    elif args.interactive:
        interactive(args.bits)
    else:
        toy_demo()
        full_demo(args.bits)
