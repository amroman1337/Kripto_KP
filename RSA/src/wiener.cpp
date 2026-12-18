#include "wiener.hpp"
#include "rsa.hpp"

std::vector<Big> WienerAttack::continuedFraction(Big numerator, Big denominator) {
    if (numerator < 0 || denominator <= 0) {
        throw std::invalid_argument("Continued fraction needs a nonnegative numerator and positive denominator");
    }
    std::vector<Big> terms;
    while (denominator != 0) {
        terms.push_back(Big(numerator / denominator));
        Big rest = numerator % denominator;
        numerator = denominator;
        denominator = rest;
    }
    return terms;
}

std::vector<Fraction> WienerAttack::buildConvergents(const std::vector<Big>& terms) {
    if (terms.empty() || terms[0] < 0) throw std::invalid_argument("Invalid continued fraction");
    Big olderNumerator = 0, previousNumerator = 1;
    Big olderDenominator = 1, previousDenominator = 0;
    std::vector<Fraction> result;
    result.reserve(terms.size());
    for (std::size_t i = 0; i < terms.size(); ++i) {
        if (i > 0 && terms[i] <= 0) throw std::invalid_argument("Invalid continued fraction term");
        Big numerator = terms[i] * previousNumerator + olderNumerator;
        Big denominator = terms[i] * previousDenominator + olderDenominator;
        result.push_back({numerator,denominator});
        olderNumerator = previousNumerator; previousNumerator = numerator;
        olderDenominator = previousDenominator; previousDenominator = denominator;
    }
    return result;
}

WienerResult WienerAttack::run(const PublicKey& key) {
    if (key.n <= 3 || key.e <= 1 || key.e >= key.n) {
        throw std::invalid_argument("Wiener needs n > 3 and 1 < e < n");
    }
    WienerResult result;
    result.terms = continuedFraction(key.e,key.n);
    result.convergents = buildConvergents(result.terms);
    for (const Fraction& fraction : result.convergents) {
        const Big& k = fraction.numerator;
        const Big& d = fraction.denominator;
        if (k == 0 || d == 0) continue;
        Big value = key.e * d - 1;
        if (value <= 0 || value % k != 0) continue;
        Big phi = value / k;
        Big sum = key.n - phi + 1;
        if (sum <= 0) continue;
        Big discriminant = sum * sum - 4 * key.n;
        if (discriminant < 0) continue;
        Big root = Arithmetic::integerSqrt(discriminant);
        if (root * root != discriminant || (sum + root) % 2 != 0) continue;
        Big p = (sum + root) / 2;
        Big q = (sum - root) / 2;
        if (p <= 1 || q <= 1 || p * q != key.n || (p - 1) * (q - 1) != phi) continue;
        result.found = true;
        result.d = d; result.phi = phi; result.p = p; result.q = q;
        break;
    }
    return result;
}

FermatResult FermatAttack::run(const Big& n, std::uint64_t maxSteps) {
    if (n <= 1 || (n & 1) == 0) throw std::invalid_argument("Fermat needs an odd integer greater than one");
    FermatResult result;
    Big a = Arithmetic::integerSqrt(n);
    if (a * a < n) ++a;
    Big difference = a * a - n;
    while (result.steps < maxSteps) {
        ++result.steps;
        Big b = Arithmetic::integerSqrt(difference);
        if (b * b == difference) {
            Big p = a - b, q = a + b;
            if (p > 1 && q > 1) {
                result.found = true;
                result.p = p; result.q = q;
            }
            return result;
        }
        difference += 2 * a + 1;
        ++a;
    }
    return result;
}

KeyPair VulnerableKeyGenerator::generate(std::size_t primeBits, long double probability) {
    RsaService::KeyGenerator generator(RsaService::TestKind::MillerRabin, probability, primeBits);
    Random random;
    while (true) {
        KeyPair pair = generator.generate();
        Big fourthRoot = Arithmetic::integerSqrt(Arithmetic::integerSqrt(pair.publicKey.n));
        Big limit = fourthRoot / 3;
        if (limit <= 4) continue;
        for (unsigned attempt = 0; attempt < 1000; ++attempt) {
            Big d = random.below(Big(limit - 3)) + 3;
            if (!RsaService::KeyGenerator::belowWienerBound(d,pair.publicKey.n)
                || Arithmetic::gcd(d, pair.phi) != 1) continue;
            Big e = Arithmetic::inverse(d, pair.phi);
            PublicKey publicKey{pair.publicKey.n, e};
            WienerResult result = WienerAttack::run(publicKey);
            if (result.found && result.d == d) {
                pair.publicKey.e = e;
                pair.privateKey.d = d;
                return pair;
            }
        }
    }
}
