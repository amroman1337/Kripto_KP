#include "demo.hpp"
#include "rsa.hpp"
#include "key_files.hpp"
#include <array>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>

void arithmeticDemo() {
    std::cout << "Number theory\n";
    std::cout << "Legendre(5,11)=" << Arithmetic::legendre(5,11) << '\n';
    std::cout << "Jacobi(1001,9907)=" << Arithmetic::jacobi(1001,9907) << '\n';
    std::cout << "gcd(84,30)=" << Arithmetic::gcd(84,30) << '\n';
    auto value = Arithmetic::extendedGcd(84,30);
    std::cout << "Bezout: gcd=" << value.gcd << ", x=" << value.x << ", y=" << value.y << '\n';
    std::cout << "binaryGcd(84,30)=" << Arithmetic::binaryGcd(84,30) << '\n';
    std::cout << "4^13 mod 497=" << Arithmetic::powerMod(4,13,497) << '\n';
    std::cout << "phi(36): definition=" << Arithmetic::phiDefinition(36)
              << ", factorization=" << Arithmetic::phiFactorization(36)
              << ", Fourier=" << Arithmetic::phiFourier(36) << '\n';
    std::cout << "lambda(36)=" << Arithmetic::carmichael(36) << '\n';
    auto lecture = Arithmetic::extendedGcd(99,78);
    std::cout << "Lecture Bezout(99,78): " << lecture.x << "*99 + " << lecture.y
              << "*78 = " << lecture.gcd << '\n';
    std::cout << "inverse(7,40)=" << Arithmetic::inverse(7,40) << '\n';
    std::cout << "Jacobi(2,15)=" << Arithmetic::jacobi(2,15) << " does not imply a square\n";
    std::cout << "CRT x=2 mod 3, x=3 mod 5, x=2 mod 7: "
              << Arithmetic::chineseRemainder({2,3,2},{3,5,7}) << '\n';
}

void primeDemo(const Big& n, long double probability) {
    FermatTest fermat; SolovayStrassenTest solovay; MillerRabinTest miller;
    const PrimalityTest* tests[] = {&fermat, &solovay, &miller};
    const char* names[] = {"Fermat", "Solovay-Strassen", "Miller-Rabin"};
    std::cout << "Primality tests: n=" << n << '\n';
    if (n >= 3 && (n & 1) != 0) {
        auto parts = MillerRabinTest::decompose(n);
        std::cout << "Miller decomposition n-1 = 2^" << parts.second << " * " << parts.first << '\n';
    }
    for (unsigned i = 0; i < 3; ++i) {
        auto result = tests[i]->test(n, probability);
        std::cout << names[i] << ": " << (result.probable ? "probable prime" : "composite")
                  << ", rounds=" << result.iterations;
        if (result.errorBoundKnown) std::cout << ", false-positive bound=" << result.errorBound;
        else std::cout << ", no universal error bound";
        std::cout << '\n';
    }
}

void rsaDemo() {
    std::cout << "RSA number and byte demonstration\n";
    RsaService service(RsaService::TestKind::MillerRabin, 0.999999L, 64);
    service.generateKeys();
    Big encrypted = service.encrypt(Big(12345));
    std::cout << "n=" << service.keys().publicKey.n << '\n';
    std::cout << "12345 -> " << encrypted << " -> " << service.decrypt(encrypted) << '\n';
    Bytes data = {'R','S','A',0,1,2,0,0};
    auto packet = service.encrypt(data);
    if (service.decrypt(packet) != data) throw std::runtime_error("Byte restoration failed");
    std::cout << "Bytes with zeros: OK\n";
    auto pair = service.keys();
    Big direct = RsaService::decrypt(encrypted,{pair.publicKey.n,pair.privateKey.d});
    std::cout << "CRT equals direct modular power: " << (direct == service.decrypt(encrypted)) << '\n';
    std::cout << "Fermat increments before factorization: "
              << RsaService::KeyGenerator::fermatDistance(pair.p,pair.q) << '\n';
    std::cout << "Private exponent below classical Wiener bound: "
              << RsaService::KeyGenerator::belowWienerBound(pair.privateKey.d,pair.publicKey.n) << '\n';
    Big first = service.keys().publicKey.n;
    service.generateKeys();
    std::cout << "Repeated generation: " << (first != service.keys().publicKey.n ? "new modulus" : "same modulus") << '\n';
    std::cout << "Wiener recovered protected key: " << WienerAttack::run(service.keys().publicKey).found << '\n';
}

void printAttack(const WienerResult& result) {
    std::cout << "Continued fraction terms: ";
    for (const Big& term : result.terms) std::cout << term << ' ';
    std::cout << '\n';
    std::cout << "Convergents k/d:\n";
    for (const auto& fraction : result.convergents) {
        std::cout << fraction.numerator << '/' << fraction.denominator << '\n';
    }
    if (result.found) {
        std::cout << "Recovered d=" << result.d << "\nphi=" << result.phi
                  << "\np=" << result.p << "\nq=" << result.q << '\n';
    } else std::cout << "Classical Wiener attack did not recover d\n";
}

void fractionsDemo() {
    auto terms = WienerAttack::continuedFraction(415,93);
    std::cout << "415/93 = [";
    for (std::size_t i = 0; i < terms.size(); ++i) std::cout << (i == 0 ? "" : ", ") << terms[i];
    std::cout << "]\nConvergents: ";
    for (const auto& fraction : WienerAttack::buildConvergents(terms)) {
        std::cout << fraction.numerator << '/' << fraction.denominator << ' ';
    }
    std::cout << '\n';
}

void fermatDemo() {
    auto weak = FermatAttack::run(5959,100);
    std::cout << "Fermat N=5959: found=" << weak.found << ", p=" << weak.p
              << ", q=" << weak.q << ", checks=" << weak.steps << '\n';
    RsaService service(RsaService::TestKind::MillerRabin,0.999999L,32);
    const auto& pair = service.generateKeys();
    auto protectedResult = FermatAttack::run(pair.publicKey.n,1000);
    std::cout << "Protected key recovered in 1000 Fermat checks: " << protectedResult.found << '\n';
}

void wienerDemo(unsigned bits) {
    std::cout << "Wiener attack demonstration\n";
    KeyPair pair = VulnerableKeyGenerator::generate(bits);
    std::cout << "n=" << pair.publicKey.n << "\ne=" << pair.publicKey.e << '\n';
    WienerResult result = WienerAttack::run(pair.publicKey);
    if (!result.found || result.d != pair.privateKey.d || result.phi != pair.phi) {
        throw std::runtime_error("Wiener demonstration failed");
    }
    printAttack(result);
}

namespace {
bool equalFiles(const std::filesystem::path& first, const std::filesystem::path& second) {
    std::ifstream a(first, std::ios::binary), b(second, std::ios::binary);
    if (!a || !b) throw std::runtime_error("Cannot compare files");
    std::array<char, 8192> left{}, right{};
    do {
        a.read(left.data(), left.size());
        b.read(right.data(), right.size());
        if (a.bad() || b.bad()) throw std::runtime_error("File comparison failed");
        if (a.gcount() != b.gcount()
            || !std::equal(left.begin(), left.begin() + a.gcount(), right.begin())) return false;
    } while (a && b);
    return a.eof() && b.eof();
}
}

void fileDemo(const std::string& directory) {
    namespace fs = std::filesystem;
    const std::array<std::string, 5> names = {
        "message.txt", "image.jpg", "sound.wav", "zeros.bin", "empty.bin"
    };
    fs::path result(directory);
    if (fs::exists(result)) throw std::runtime_error("Demo directory already exists; choose a new one");
    for (const auto& name : names) {
        if (!fs::is_regular_file(fs::path("samples") / name)) {
            throw std::runtime_error("Missing sample: " + name);
        }
    }

    fs::create_directories(result / "encrypted");
    fs::create_directory(result / "restored");
    RsaService rsa(RsaService::TestKind::MillerRabin, 0.999999L, 128);
    const auto& pair = rsa.generateKeys();
    saveKeys((result / "normal").string(), pair);
    std::cout << "Modulus bits: " << bitLength(pair.publicKey.n) << '\n';

    for (std::size_t start = 0; start < names.size(); start += 2) {
        std::size_t end = std::min(start + 2, names.size());
        std::vector<std::future<void>> jobs;
        for (std::size_t i = start; i < end; ++i) {
            jobs.push_back(RsaService::encryptFile((fs::path("samples") / names[i]).string(),
                (result / "encrypted" / (names[i] + ".rsa")).string(), pair.publicKey, 2));
        }
        for (auto& job : jobs) job.get();
        jobs.clear();
        for (std::size_t i = start; i < end; ++i) {
            jobs.push_back(RsaService::decryptFile(
                (result / "encrypted" / (names[i] + ".rsa")).string(),
                (result / "restored" / names[i]).string(), pair.privateKey, 2));
        }
        for (auto& job : jobs) job.get();
        for (std::size_t i = start; i < end; ++i) {
            fs::path original = fs::path("samples") / names[i];
            if (!equalFiles(original, result / "restored" / names[i])) {
                throw std::runtime_error("Restored file differs: " + names[i]);
            }
            std::cout << names[i] << ": OK (" << fs::file_size(original) << " bytes)\n";
        }
    }

    if (WienerAttack::run(pair.publicKey).found) throw std::runtime_error("Normal key is vulnerable");
    std::cout << "Normal key: Wiener did not recover d\n";
    auto weak = VulnerableKeyGenerator::generate(32);
    saveKeys((result / "weak").string(), weak);
    auto attack = WienerAttack::run(weak.publicKey);
    if (!attack.found || attack.d != weak.privateKey.d) throw std::runtime_error("Weak key recovery failed");
    std::cout << "Weak key: recovered d = " << attack.d << " (matches original)\n";
    std::cout << "ALL FILE DEMONSTRATIONS PASSED\n";
}
