#include "arithmetic.hpp"

namespace {
BezoutResult extendedPositive(const Big& a, const Big& b) {
    if (b == 0) return {a,1,0};
    BezoutResult result = extendedPositive(b,Big(a % b));
    return {result.gcd,result.y,Big(result.x - (a / b) * result.y)};
}
}

Big Arithmetic::gcd(Big a, Big b) {
    a = absolute(a); b = absolute(b);
    while (b != 0) { Big rest = a % b; a = b; b = rest; }
    return a;
}

Big Arithmetic::lcm(const Big& a, const Big& b) {
    if (a == 0 || b == 0) return 0;
    return absolute(Big((a / gcd(a,b)) * b));
}

BezoutResult Arithmetic::extendedGcd(Big a, Big b) {
    BezoutResult result = extendedPositive(absolute(a),absolute(b));
    if (a < 0) result.x = -result.x;
    if (b < 0) result.y = -result.y;
    return result;
}

Big Arithmetic::binaryGcd(Big a, Big b) {
    a = absolute(a); b = absolute(b);
    if (a == 0) return b;
    if (b == 0) return a;
    std::size_t shift = 0;
    while ((a & 1) == 0 && (b & 1) == 0) { a >>= 1; b >>= 1; ++shift; }
    while (a != b) {
        if ((a & 1) == 0) a >>= 1;
        else if ((b & 1) == 0) b >>= 1;
        else if (a > b) a = (a - b) >> 1;
        else b = (b - a) >> 1;
    }
    return a << shift;
}

Big Arithmetic::powerMod(Big base, Big degree, const Big& modulus) {
    if (modulus <= 0 || degree < 0) throw std::invalid_argument("Invalid modular power arguments");
    base %= modulus;
    if (base < 0) base += modulus;
    Big result = Big(1) % modulus;
    while (degree > 0) {
        if ((degree & 1) != 0) result = result * base % modulus;
        base = base * base % modulus;
        degree >>= 1;
    }
    return result;
}

int Arithmetic::jacobi(Big a, Big n) {
    if (n <= 0 || (n & 1) == 0) throw std::invalid_argument("Jacobi denominator must be positive and odd");
    a %= n;
    if (a < 0) a += n;
    int sign = 1;
    while (a != 0) {
        while ((a & 1) == 0) {
            a >>= 1;
            Big rest = n % 8;
            if (rest == 3 || rest == 5) sign = -sign;
        }
        Big old = a; a = n; n = old;
        if (a % 4 == 3 && n % 4 == 3) sign = -sign;
        a %= n;
    }
    return n == 1 ? sign : 0;
}

int Arithmetic::legendre(const Big& a, const Big& prime) {
    if (prime <= 2 || (prime & 1) == 0) throw std::invalid_argument("Legendre needs an odd prime modulus");
    Big value = powerMod(a, Big((prime - 1) / 2), prime);
    if (value == 0) return 0;
    if (value == 1) return 1;
    if (value == prime - 1) return -1;
    throw std::invalid_argument("Legendre prime precondition is violated");
}

std::vector<std::pair<Big, unsigned>> Arithmetic::factorize(Big n) {
    if (n < 1) throw std::invalid_argument("Factorization needs a positive integer");
    std::vector<std::pair<Big, unsigned>> result;
    for (Big p = 2; p <= n / p; p += p == 2 ? 1 : 2) {
        if (n % p != 0) continue;
        unsigned count = 0;
        do { n /= p; ++count; } while (n % p == 0);
        result.emplace_back(p, count);
    }
    if (n > 1) result.emplace_back(n, 1);
    return result;
}

Big Arithmetic::phiDefinition(std::uint32_t n) {
    if (n == 0 || n > 1000000) throw std::invalid_argument("Definition method supports n=1..1000000");
    Big result = 0;
    for (std::uint32_t k = 1; k <= n; ++k) if (gcd(Big(k), Big(n)) == 1) ++result;
    return result;
}

Big Arithmetic::phiFactorization(const Big& n) {
    Big result = 1;
    for (const auto& factor : factorize(n)) {
        Big component = factor.first - 1;
        for (unsigned i = 1; i < factor.second; ++i) component *= factor.first;
        result *= component;
    }
    return result;
}

namespace {
long double cosine(long double x) {
    constexpr long double pi = 3.141592653589793238462643383279502884L;
    if (x > pi) x -= 2 * pi;
    long double term = 1, result = 1;
    for (unsigned i = 1; i < 80; ++i) {
        term *= -x * x / ((2 * i - 1) * (2 * i));
        result += term;
        if (term < 1e-25L && term > -1e-25L) break;
    }
    return result;
}
}

Big Arithmetic::phiFourier(std::uint32_t n) {
    if (n == 0 || n > 1000000) throw std::invalid_argument("Fourier method supports n=1..1000000");
    constexpr long double pi = 3.141592653589793238462643383279502884L;
    long double sum = 0, correction = 0;
    for (std::uint32_t k = 1; k <= n; ++k) {
        Big divisor = gcd(Big(k), Big(n));
        long double term = static_cast<long double>(divisor.get_ui()) * cosine(2 * pi * k / n);
        long double adjusted = term - correction;
        long double next = sum + adjusted;
        correction = (next - sum) - adjusted;
        sum = next;
    }
    long long rounded = static_cast<long long>(sum + 0.5L);
    if (rounded < 0 || rounded > n) throw std::runtime_error("Fourier numerical error");
    return Big(std::to_string(rounded));
}

Big Arithmetic::carmichael(const Big& n) {
    Big result = 1;
    for (const auto& factor : factorize(n)) {
        const Big& p = factor.first;
        unsigned degree = factor.second;
        Big value = 1;
        if (p == 2 && degree >= 3) value <<= degree - 2;
        else {
            for (unsigned i = 1; i < degree; ++i) value *= p;
            value *= p - 1;
        }
        result = lcm(result,value);
    }
    return result;
}

Big Arithmetic::inverse(const Big& a, const Big& modulus) {
    if (modulus <= 1) throw std::invalid_argument("Invalid inverse modulus");
    auto result = extendedGcd(a, modulus);
    if (result.gcd != 1) throw std::invalid_argument("Inverse does not exist");
    Big value = result.x % modulus;
    if (value < 0) value += modulus;
    return value;
}

Big Arithmetic::integerSqrt(const Big& n) {
    if (n < 0) throw std::invalid_argument("Negative square root");
    if (n < 2) return n;
    Big x = Big(1) << ((bitLength(n) + 1) / 2);
    while (true) {
        Big next = (x + n / x) / 2;
        if (next >= x) return x;
        x = next;
    }
}

Big Arithmetic::chineseRemainder(const std::vector<Big>& remainders,
                                const std::vector<Big>& moduli) {
    if (moduli.empty() || remainders.size() != moduli.size()) {
        throw std::invalid_argument("Invalid congruence system");
    }
    Big product = 1;
    for (const Big& modulus : moduli) {
        if (modulus <= 1 || gcd(product,modulus) != 1) {
            throw std::invalid_argument("CRT moduli must be pairwise coprime and greater than one");
        }
        product *= modulus;
    }
    Big result = 0;
    for (std::size_t i = 0; i < moduli.size(); ++i) {
        Big part = product / moduli[i];
        Big reciprocal = inverse(part,moduli[i]);
        Big remainder = remainders[i] % moduli[i];
        if (remainder < 0) remainder += moduli[i];
        result = (result + remainder * part * reciprocal) % product;
    }
    return result;
}
