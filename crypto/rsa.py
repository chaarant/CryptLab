from math import gcd


def is_prime(number):
    if number < 2:
        return False

    if number == 2:
        return True

    if number % 2 == 0:
        return False

    divisor = 3

    while divisor * divisor <= number:
        if number % divisor == 0:
            return False

        divisor += 2

    return True


def choose_public_exponent(phi):
    preferred_values = [65537, 257, 17, 5, 3]

    for value in preferred_values:
        if value < phi and gcd(value, phi) == 1:
            return value

    for value in range(3, phi, 2):
        if gcd(value, phi) == 1:
            return value

    raise ValueError(
        "Could not find a valid public exponent."
    )


def generate_keys(p, q):
    if not is_prime(p) or not is_prime(q):
        raise ValueError(
            "Both p and q must be prime numbers."
        )

    if p == q:
        raise ValueError(
            "p and q must be different prime numbers."
        )

    n = p * q
    phi = (p - 1) * (q - 1)

    e = choose_public_exponent(phi)

    d = pow(
        e,
        -1,
        phi
    )

    return {
        "p": p,
        "q": q,
        "n": n,
        "phi": phi,
        "e": e,
        "d": d
    }


def encrypt_number(message, e, n):
    if message < 0:
        raise ValueError(
            "Message number cannot be negative."
        )

    if message >= n:
        raise ValueError(
            f"Message number must be smaller than n ({n})."
        )

    return pow(
        message,
        e,
        n
    )


def decrypt_number(ciphertext, d, n):
    return pow(
        ciphertext,
        d,
        n
    )