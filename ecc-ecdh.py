# Educational ECC and ECDH on y^2 = x^3 + 2x + 2 (mod 17). Not secure for real use.
p, a, b = 17, 2, 2
G = (5, 1)
n = 19  # order of G


def is_nonsingular():
    return (4 * a**3 + 27 * b**2) % p != 0


# None is the point at infinity O
def is_on_curve(P):
    if P is None:
        return True
    x, y = P
    if not (0 <= x < p and 0 <= y < p):
        return False
    return (y * y) % p == (x**3 + a * x + b) % p


def point_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if P == Q:
        numerator, denominator = 3 * x1**2 + a, 2 * y1
    else:
        numerator, denominator = y2 - y1, x2 - x1
    lam = numerator * pow(denominator, -1, p) % p
    x3 = (lam**2 - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


# double-and-add
def scalar_mult(k, P):
    result = None
    while k > 0:
        if k & 1:
            result = point_add(result, P)
        P = point_add(P, P)
        k >>= 1
    return result


print("Curve is non-singular:", is_nonsingular())
for P in [(5, 1), (0, 0), (6, 3), (3, 7)]:
    print(P, is_on_curve(P))

for k in range(1, n + 1):
    print(k, "* G =", scalar_mult(k, G))

alice_private, bob_private = 5, 7
alice_public = scalar_mult(alice_private, G)
bob_public = scalar_mult(bob_private, G)
alice_secret = scalar_mult(alice_private, bob_public)
bob_secret = scalar_mult(bob_private, alice_public)

print("Alice public:", alice_public)
print("Bob public:", bob_public)
print("Alice secret:", alice_secret)
print("Bob secret:", bob_secret)
print("Keys match:", alice_secret == bob_secret)
