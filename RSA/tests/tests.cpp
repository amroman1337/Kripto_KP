#include "../src/rsa.hpp"
#include "../src/wiener.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template<class Work>
void fails(Work work) {
    bool caught = false;
    try { work(); } catch (const std::exception&) { caught = true; }
    check(caught, "Expected exception");
}

bool smallPrime(unsigned n) {
    if (n < 2) return false;
    for (unsigned p = 2; p <= n / p; ++p) if (n % p == 0) return false;
    return true;
}

void testArithmetic() {
    for (int a = -60; a <= 60; ++a) {
        for (int b = -60; b <= 60; ++b) {
            unsigned x = static_cast<unsigned>(a < 0 ? -a : a);
            unsigned y = static_cast<unsigned>(b < 0 ? -b : b);
            unsigned expected = 0;
            for (unsigned d = 1; d <= std::max(x, y); ++d) if (x % d == 0 && y % d == 0) expected = d;
            check(Arithmetic::gcd(a,b) == expected, "Euclidean gcd");
            check(Arithmetic::binaryGcd(a,b) == expected, "Binary gcd");
            auto result = Arithmetic::extendedGcd(a,b);
            check(result.gcd == expected && a * result.x + b * result.y == result.gcd, "Bezout identity");
        }
    }
    for (unsigned p = 3; p < 150; p += 2) {
        if (!smallPrime(p)) continue;
        for (unsigned a = 0; a < p; ++a) {
            int expected = a == 0 ? 0 : -1;
            for (unsigned x = 1; x < p; ++x) if (x*x % p == a) expected = 1;
            check(Arithmetic::legendre(Big(a),Big(p)) == expected, "Legendre residue check");
        }
    }
    for (unsigned n = 1; n <= 151; n += 2) {
        for (int a = -5; a <= 20; ++a) {
            int expected = 1;
            for (const auto& factor : Arithmetic::factorize(Big(n))) {
                for (unsigned i = 0; i < factor.second; ++i) expected *= Arithmetic::legendre(Big(a),factor.first);
            }
            check(Arithmetic::jacobi(Big(a),Big(n)) == expected, "Jacobi product check");
        }
    }
    for (unsigned n = 1; n <= 500; ++n) {
        Big expected = Arithmetic::phiDefinition(n);
        check(Arithmetic::phiFactorization(Big(n)) == expected, "Phi factorization");
        check(Arithmetic::phiFourier(n) == expected, "Phi Fourier");
        Big lambda = Arithmetic::carmichael(Big(n));
        Big brute = 1;
        if (n > 1) {
            while (true) {
                bool good = true;
                for (unsigned a = 1; a < n; ++a) {
                    if (Arithmetic::gcd(Big(a),Big(n)) == 1
                        && Arithmetic::powerMod(Big(a),brute,Big(n)) != 1) { good = false; break; }
                }
                if (good) break;
                ++brute;
            }
        }
        check(lambda == brute, "Carmichael minimal exponent");
    }
    for (unsigned n : {99991u,100000u,1000000u}) {
        check(Arithmetic::phiFourier(n) == Arithmetic::phiFactorization(Big(n)), "Large Fourier case");
    }
    for (unsigned n = 0; n < 1000; ++n) {
        Big root = Arithmetic::integerSqrt(Big(n));
        check(root*root <= n && (root+1)*(root+1) > n, "Integer square root");
    }
    Big huge("123456789012345678901234567890123456789");
    Big square = huge*huge;
    check(Arithmetic::integerSqrt(square) == huge, "Large square root");
    check(Arithmetic::powerMod(4,13,497) == 445, "Modular power example");
    check(Arithmetic::powerMod(-2,3,5) == 2, "Negative modular base");
    check(Arithmetic::powerMod(7,0,1) == 0, "Modulus one");
    check(Arithmetic::inverse(17,3120) == 2753, "Modular inverse");
    auto lecture = Arithmetic::extendedGcd(99,78);
    check(lecture.gcd == 3 && lecture.x == -11 && lecture.y == 14, "Lecture Bezout example");
    check(Arithmetic::inverse(7,40) == 23, "Lecture inverse example");
    check(Arithmetic::lcm(-12,18) == 36 && Arithmetic::lcm(0,7) == 0, "Least common multiple");
    check(Arithmetic::chineseRemainder({2,3,2},{3,5,7}) == 23, "CRT known example");
    check(Arithmetic::chineseRemainder({-1,2},{5,7}) == 9, "CRT negative remainder");
    for (unsigned n = 0; n < 105; ++n) {
        check(Arithmetic::chineseRemainder({Big(n%3),Big(n%5),Big(n%7)},{3,5,7}) == n,
              "CRT exhaustive reconstruction");
    }
    fails([] { Arithmetic::chineseRemainder({1,2},{6,9}); });
    fails([] { Arithmetic::chineseRemainder({1},{3,5}); });
    fails([] { Arithmetic::chineseRemainder({},{}); });
    fails([] { Arithmetic::inverse(6,9); });
    fails([] { Arithmetic::jacobi(2,4); });
    fails([] { Arithmetic::powerMod(2,-1,7); });
    fails([] { Arithmetic::phiDefinition(0); });
    fails([] { Arithmetic::phiFourier(1000001); });
    std::cout << "Arithmetic, symbols, phi methods, lambda and roots OK\n";
}

void testPrimality() {
    FermatTest fermat; SolovayStrassenTest solovay; MillerRabinTest miller;
    for (unsigned n = 0; n <= 500; ++n) {
        bool expected = smallPrime(n);
        check(solovay.test(Big(n),0.999999999999L).probable == expected, "Solovay small values");
        check(miller.test(Big(n),0.999999999999L).probable == expected, "Miller small values");
        if (expected) check(fermat.test(Big(n),0.9999L).probable, "Fermat rejected prime");
    }
    check(fermat.checkBase(561,2), "Carmichael example");
    check(Arithmetic::jacobi(2,15) == 1, "Jacobi one example");
    for (unsigned x = 0; x < 15; ++x) check(x*x%15 != 2, "Jacobi one is not enough for a square");
    check(!solovay.checkBase(15,2), "Solovay lecture example");
    check(!miller.checkBase(561,2), "Miller Carmichael rejection");
    auto parts = MillerRabinTest::decompose(561);
    check(parts.first == 35 && parts.second == 4, "Miller n-1 decomposition");
    check(miller.plan(0.5L).rounds == 1 && solovay.plan(0.5L).rounds == 1, "Minimum confidence plan");
    fails([&] { miller.checkBase(17,1); });
    fails([] { MillerRabinTest::decompose(8); });
    auto f = fermat.test(101,0.999999L);
    auto s = solovay.test(101,0.999999L);
    auto m = miller.test(101,0.999999L);
    check(!f.errorBoundKnown, "Fermat must not claim universal confidence");
    check(s.iterations == 20 && m.iterations == 10, "Template iteration count");
    check(s.errorBound <= 0.000001L && m.errorBound <= 0.000001L, "Error bounds");
    fails([&] { miller.test(17,1); });
    fails([&] { miller.test(17,0.49L); });
    std::cout << "Primality: three tests, template method, bounds and Carmichael example OK\n";
}

void checkProtected(const KeyPair& pair, unsigned bits) {
    check(pair.p != pair.q, "Equal factors");
    check(bitLength(pair.p) == bits && bitLength(pair.q) == bits, "Candidate bit length");
    check(pair.publicKey.n == pair.p*pair.q, "RSA modulus");
    check(pair.privateKey.p == pair.p && pair.privateKey.q == pair.q, "Private factors for CRT");
    check(pair.phi == (pair.p-1)*(pair.q-1), "RSA phi");
    check(pair.publicKey.e*pair.privateKey.d % pair.phi == 1, "RSA inverse relation");
    Big root = Arithmetic::integerSqrt(pair.publicKey.n);
    if (root*root < pair.publicKey.n) ++root;
    check((pair.p+pair.q)/2-root >= (Big(1) << (bits/2)), "Fermat minimum distance");
    check(pair.privateKey.d > Arithmetic::integerSqrt(pair.publicKey.n), "Large private exponent");
    check(!RsaService::KeyGenerator::belowWienerBound(pair.privateKey.d,pair.publicKey.n), "Exact Wiener bound");
    auto fermat = FermatAttack::run(pair.publicKey.n,1000);
    check(!fermat.found, "Fermat recovered a protected key too quickly");
    check(!WienerAttack::run(pair.publicKey).found, "Protected key was recovered");
}

void testRsa() {
    check(RsaService::encrypt(65,{3233,17}) == 2790, "Textbook RSA vector");
    check(RsaService::decrypt(2790,{3233,2753}) == 65, "Textbook RSA inverse");
    for (unsigned m = 0; m < 3233; ++m) {
        Big cipher = RsaService::encrypt(Big(m),{3233,17});
        Big direct = RsaService::decrypt(cipher,{3233,2753});
        Big crt = RsaService::decrypt(cipher,{3233,2753,61,53});
        check(direct == m && crt == direct, "CRT and direct RSA including non-units");
    }
    fails([] { RsaService::decrypt(2,{3233,2753,61,59}); });
    for (auto kind : {RsaService::TestKind::Fermat,RsaService::TestKind::SolovayStrassen,RsaService::TestKind::MillerRabin}) {
        RsaService rsa(kind,0.999999999999L,32);
        fails([&] { rsa.encrypt(Big(1)); });
        for (unsigned repetition = 0; repetition < 3; ++repetition) {
            checkProtected(rsa.generateKeys(),32);
            for (Big message : std::vector<Big>{0,1,65,rsa.keys().p,Big(rsa.keys().publicKey.n-1)}) {
                check(rsa.decrypt(rsa.encrypt(message)) == message, "Integer RSA roundtrip");
            }
            for (unsigned size : {0u,1u,7u,8u,9u,200u}) {
                Bytes plain(size,0);
                for (unsigned i = 0; i < size; ++i) plain[i] = static_cast<std::uint8_t>(i);
                if (size > 1) plain[size-1] = plain[size-2] = 0;
                check(rsa.decrypt(rsa.encrypt(plain)) == plain, "Bytes with zeros");
            }
        }
    }
    fails([] { RsaService rsa(RsaService::TestKind::MillerRabin,0.9L,8); });
    fails([] { RsaService::encrypt(3233,{3233,17}); });
    std::cout << "RSA: known vector, all selected tests, key regeneration and protections OK\n";
}

void testWiener() {
    auto terms = WienerAttack::continuedFraction(415,93);
    check(terms == std::vector<Big>({4,2,6,7}), "Lecture continued fraction");
    auto fractions = WienerAttack::buildConvergents(terms);
    const std::vector<Fraction> expected = {{4,1},{9,2},{58,13},{415,93}};
    check(fractions.size() == expected.size(), "Convergent count");
    for (std::size_t i = 0; i < expected.size(); ++i) {
        check(fractions[i].numerator == expected[i].numerator
            && fractions[i].denominator == expected[i].denominator, "Euler recurrence");
    }
    check(WienerAttack::continuedFraction(0,7) == std::vector<Big>({0}), "Zero continued fraction");
    fails([] { WienerAttack::continuedFraction(1,0); });
    fails([] { WienerAttack::buildConvergents({0,0}); });
    auto fermat = FermatAttack::run(5959,3);
    check(fermat.found && fermat.p == 59 && fermat.q == 101 && fermat.steps == 3, "Fermat difference of squares");
    check(!FermatAttack::run(5959,2).found && !FermatAttack::run(5959,0).found, "Fermat limit");
    auto square = FermatAttack::run(49,1);
    check(square.found && square.p == 7 && square.q == 7, "Fermat perfect square");
    check(!FermatAttack::run(13,100).found, "Fermat prime has no nontrivial factors");
    check(RsaService::KeyGenerator::belowWienerBound(2,1297), "Strict Wiener inequality");
    check(!RsaService::KeyGenerator::belowWienerBound(2,1296), "Wiener equality boundary");
    auto classic = WienerAttack::run({90581,17993});
    check(classic.found && classic.d == 5 && classic.phi == 89964, "Known vulnerable key");
    check(classic.convergents.front().numerator == 0 && classic.convergents.front().denominator == 1, "First convergent");
    check(classic.convergents.back().numerator == 17993 && classic.convergents.back().denominator == 90581, "Full collection");
    for (unsigned i = 0; i < 4; ++i) {
        auto pair = VulnerableKeyGenerator::generate(32,0.999999999999L);
        auto attack = WienerAttack::run(pair.publicKey);
        check(attack.found && attack.d == pair.privateKey.d && attack.phi == pair.phi, "Generated weak key");
        check(RsaService::decrypt(RsaService::encrypt(123,pair.publicKey),{pair.publicKey.n,attack.d}) == 123,
              "Recovered exponent decrypts");
    }
    std::cout << "Wiener and Fermat: known example, generated weak keys, d, phi and convergents OK\n";
}

void testFiles(const std::filesystem::path& directory) {
    RsaService rsa(RsaService::TestKind::MillerRabin,0.999999999999L,32);
    rsa.generateKeys();
    for (unsigned size : {0u,1u,7u,8u,65536u,65553u}) {
        auto plain = directory/"plain.bin", cipher = directory/"cipher.rsa", serial = directory/"serial.rsa", restored = directory/"restored.bin";
        Bytes source(size,0);
        for (unsigned i = 0; i < size; ++i) source[i] = static_cast<std::uint8_t>(i*31);
        if (size > 1) source[size-1] = source[size-2] = 0;
        { std::ofstream out(plain,std::ios::binary); out.write(reinterpret_cast<const char*>(source.data()),source.size()); }
        fails([&] { RsaService::encryptFile(plain.string(),cipher.string(),{rsa.keys().publicKey.n,1},2).get(); });
        fails([&] { RsaService::encryptFile(plain.string(),cipher.string(),rsa.keys().publicKey,0).get(); });
        check(!std::filesystem::exists(cipher), "Invalid arguments left an output");
        RsaService::encryptFile(plain.string(),cipher.string(),rsa.keys().publicKey,2).get();
        RsaService::encryptFile(plain.string(),serial.string(),rsa.keys().publicKey,1).get();
        check(std::filesystem::file_size(cipher) == std::filesystem::file_size(serial), "Sequential ciphertext size");
        {
            std::ifstream a(cipher,std::ios::binary), b(serial,std::ios::binary);
            char x,y;
            while (a.get(x)) { check(static_cast<bool>(b.get(y)) && x==y,"Parallel ciphertext mismatch"); }
        }
        RsaService::decryptFile(cipher.string(),restored.string(),rsa.keys().privateKey,2).get();
        check(std::filesystem::file_size(restored) == source.size(), "Restored length");
        { std::ifstream in(restored,std::ios::binary); Bytes actual(source.size());
          in.read(reinterpret_cast<char*>(actual.data()),actual.size()); check(actual==source,"Restored file bytes"); }
        fails([&] { RsaService::encryptFile(plain.string(),cipher.string(),rsa.keys().publicKey).get(); });
        std::filesystem::remove(restored);
        std::filesystem::resize_file(cipher,std::filesystem::file_size(cipher)-1);
        fails([&] { RsaService::decryptFile(cipher.string(),restored.string(),rsa.keys().privateKey).get(); });
        check(!std::filesystem::exists(restored),"Invalid file left an output");
        for (auto path : {plain,cipher,serial}) std::filesystem::remove(path);
    }
    std::cout << "Streaming files: zero tails, chunk boundary, parallel equality and errors OK\n";
}

int main() {
    std::filesystem::path directory;
    try {
        for (unsigned i=0; i<100; ++i) {
            auto path=std::filesystem::current_path()/("rsa_test_"+std::to_string(i));
            if (std::filesystem::create_directory(path)) {directory=path;break;}
        }
        if (directory.empty()) throw std::runtime_error("Cannot create test directory");
        testArithmetic(); testPrimality(); testRsa(); testWiener(); testFiles(directory);
        std::filesystem::remove_all(directory);
        std::cout << "ALL TESTS PASSED\n";
    } catch (const std::exception& error) {
        if (!directory.empty()) {std::error_code ignored;std::filesystem::remove_all(directory,ignored);}
        std::cerr << "TEST FAILED: " << error.what() << '\n';return 1;
    }
    return 0;
}
