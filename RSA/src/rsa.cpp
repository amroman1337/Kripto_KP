#include "rsa.hpp"
#include "wiener.hpp"
#include <algorithm>
#include <array>

RsaService::KeyGenerator::KeyGenerator(TestKind kind, long double probability, std::size_t primeBits)
    : kind(kind), probability(probability), primeBits(primeBits) {
    if (!(probability >= 0.5L && probability < 1)) throw std::invalid_argument("Invalid probability");
    if (primeBits < 16 || primeBits > 2048) throw std::invalid_argument("Prime length must be 16..2048 bits");
    switch (kind) {
        case TestKind::Fermat: selected = std::make_unique<FermatTest>(); break;
        case TestKind::SolovayStrassen: selected = std::make_unique<SolovayStrassenTest>(); break;
        case TestKind::MillerRabin: selected = std::make_unique<MillerRabinTest>(); break;
        default: throw std::invalid_argument("Unknown primality test");
    }
}

Big RsaService::KeyGenerator::generatePrime() {
    const std::array<unsigned, 11> small = {3,5,7,11,13,17,19,23,29,31,37};
    MillerRabinTest guard;
    while (true) {
        Big candidate = random.bits(primeBits);
        candidate |= Big(1) << (primeBits - 1);
        candidate |= 1;
        bool divisible = false;
        for (unsigned prime : small) if (candidate % prime == 0) { divisible = true; break; }
        if (divisible || !selected->test(candidate, probability).probable) continue;
        if (kind != TestKind::MillerRabin && !guard.test(candidate, probability).probable) continue;
        return candidate;
    }
}

Big RsaService::KeyGenerator::fermatDistance(const Big& p, const Big& q) {
    if (p <= 1 || q <= 1 || (p & 1) == 0 || (q & 1) == 0) {
        throw std::invalid_argument("Fermat distance needs odd factors greater than one");
    }
    Big n = p * q;
    Big start = Arithmetic::integerSqrt(n);
    if (start * start < n) ++start;
    return Big((p + q) / 2 - start);
}

bool RsaService::KeyGenerator::belowWienerBound(const Big& d, const Big& n) {
    if (d <= 0 || n <= 0) throw std::invalid_argument("Invalid Wiener bound arguments");
    Big value = 3 * d;
    value *= value;
    return value * value < n;
}

KeyPair RsaService::KeyGenerator::generate() {
    while (true) {
        Big p = generatePrime(), q = generatePrime();
        if (p == q || absolute(Big(p - q)) < (Big(1) << (primeBits - 3))) continue;
        Big n = p * q;
        std::size_t modulusBits = bitLength(n);
        Big lectureGap = Big(1) << (modulusBits / 2 > 100 ? modulusBits / 2 - 100 : 0);
        if (absolute(Big(p - q)) <= lectureGap) continue;
        Big fermatSteps = fermatDistance(p,q);
        if (fermatSteps < (Big(1) << (primeBits / 2))) continue;
        Big phi = (p - 1) * (q - 1);
        Big e = 65537;
        if (Arithmetic::gcd(e, phi) != 1 || Arithmetic::gcd(e, n) != 1) continue;
        Big d = Arithmetic::inverse(e, phi);
        if (belowWienerBound(d,n) || d <= Arithmetic::integerSqrt(n)) continue;
        PublicKey publicKey{n, e};
        if (WienerAttack::run(publicKey).found) continue;
        return {publicKey, {n, d, p, q}, p, q, phi};
    }
}

RsaService::RsaService(TestKind kind, long double probability, std::size_t primeBits)
    : generator(kind, probability, primeBits) {}

const KeyPair& RsaService::generateKeys() {
    current = generator.generate();
    return *current;
}

const KeyPair& RsaService::keys() const {
    if (!current) throw std::logic_error("Generate keys first");
    return *current;
}

Big RsaService::encrypt(const Big& message, const PublicKey& key) {
    if (key.n <= 3 || key.e <= 1 || message < 0 || message >= key.n) {
        throw std::invalid_argument("Invalid RSA public key or message");
    }
    return Arithmetic::powerMod(message, key.e, key.n);
}

Big RsaService::decrypt(const Big& message, const PrivateKey& key) {
    if (key.n <= 3 || key.d <= 0 || message < 0 || message >= key.n) {
        throw std::invalid_argument("Invalid RSA private key or ciphertext");
    }
    if (key.p == 0 && key.q == 0) return Arithmetic::powerMod(message,key.d,key.n);
    if (key.p <= 1 || key.q <= 1 || key.p == key.q || key.p * key.q != key.n) {
        throw std::invalid_argument("Invalid RSA private factors");
    }
    Big moduloP = Arithmetic::powerMod(message,key.d,key.p);
    Big moduloQ = Arithmetic::powerMod(message,key.d,key.q);
    return Arithmetic::chineseRemainder({moduloP,moduloQ},{key.p,key.q});
}

Big RsaService::encrypt(const Big& message) const { return encrypt(message, keys().publicKey); }
Big RsaService::decrypt(const Big& message) const { return decrypt(message, keys().privateKey); }

EncryptedData RsaService::encrypt(const Bytes& data) const {
    const PublicKey& key = keys().publicKey;
    std::size_t plainSize = (bitLength(key.n) - 1) / 8;
    std::size_t cipherSize = (bitLength(key.n) + 7) / 8;
    EncryptedData result{{}, data.size()};
    for (std::size_t start = 0; start < data.size(); start += plainSize) {
        Bytes plain(plainSize, 0);
        std::size_t count = std::min(plainSize, data.size() - start);
        std::copy_n(data.begin() + start, count, plain.begin());
        Bytes cipher = toBytes(encrypt(fromBytes(plain.data(), plain.size()), key), cipherSize);
        result.bytes.insert(result.bytes.end(), cipher.begin(), cipher.end());
    }
    return result;
}

Bytes RsaService::decrypt(const EncryptedData& data) const {
    const PrivateKey& key = keys().privateKey;
    std::size_t plainSize = (bitLength(key.n) - 1) / 8;
    std::size_t cipherSize = (bitLength(key.n) + 7) / 8;
    std::size_t count = data.originalSize / plainSize + (data.originalSize % plainSize != 0);
    if (data.bytes.size() % cipherSize != 0 || data.bytes.size() / cipherSize != count) {
        throw std::invalid_argument("Invalid RSA data length");
    }
    Bytes result;
    result.reserve(data.originalSize);
    for (std::size_t start = 0; start < data.bytes.size(); start += cipherSize) {
        Bytes plain = toBytes(decrypt(fromBytes(data.bytes.data() + start, cipherSize), key), plainSize);
        std::size_t take = std::min(plainSize, data.originalSize - result.size());
        for (std::size_t i = take; i < plain.size(); ++i) if (plain[i] != 0) throw std::runtime_error("Invalid zero tail");
        result.insert(result.end(), plain.begin(), plain.begin() + take);
    }
    return result;
}
