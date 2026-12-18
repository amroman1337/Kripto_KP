#include "rsa.hpp"
#include "wiener.hpp"
#include "key_files.hpp"
#include "demo.hpp"
#include <iomanip>
#include <iostream>

namespace {
unsigned readCount(const std::string& text, unsigned limit) {
    Big value = parseBig(text);
    if (value < 1 || value > limit) throw std::invalid_argument("Integer parameter is outside its range");
    return static_cast<unsigned>(value.get_ui());
}

long double readProbability(const std::string& text) {
    std::size_t end = 0;
    long double value = std::stold(text, &end);
    if (end != text.size() || !(value >= 0.5L && value < 1)) throw std::invalid_argument("Invalid probability");
    return value;
}

RsaService::TestKind readTest(const std::string& name) {
    if (name == "fermat") return RsaService::TestKind::Fermat;
    if (name == "solovay") return RsaService::TestKind::SolovayStrassen;
    if (name == "miller") return RsaService::TestKind::MillerRabin;
    throw std::invalid_argument("Tests: fermat, solovay, miller");
}

void help() {
    std::cout << "demo | demo-files [result-directory] | rsa-demo | wiener-demo [primeBits]\n"
              << "math | fractions | fermat-demo\n"
              << "primes <n> [probability]\n"
              << "keygen <prefix> [primeBits] [fermat|solovay|miller] [probability]\n"
              << "weak-keygen <prefix> [primeBits]\n"
              << "encrypt <key.public> <input> <output> [workers]\n"
              << "decrypt <key.private> <input> <output> [workers]\n"
              << "attack <key.public>\n";
}
}

int main(int argc, char* argv[]) {
    try {
        std::cout << std::boolalpha << std::setprecision(10);
        if (argc < 2) { help(); return 0; }
        std::string command = argv[1];
        if (command == "demo" && argc == 2) {
            arithmeticDemo(); primeDemo(101,0.999999L); primeDemo(561,0.999999L);
            rsaDemo(); fractionsDemo(); fermatDemo(); wienerDemo(32);
        } else if (command == "demo-files" && (argc == 2 || argc == 3)) {
            fileDemo(argc == 3 ? argv[2] : "result/demo");
        } else if (command == "math" && argc == 2) arithmeticDemo();
        else if (command == "primes" && (argc == 3 || argc == 4)) {
            primeDemo(parseBig(argv[2]), argc == 4 ? readProbability(argv[3]) : 0.999999L);
        } else if (command == "rsa-demo" && argc == 2) rsaDemo();
        else if (command == "fractions" && argc == 2) fractionsDemo();
        else if (command == "fermat-demo" && argc == 2) fermatDemo();
        else if (command == "wiener-demo" && (argc == 2 || argc == 3)) {
            wienerDemo(argc == 3 ? readCount(argv[2], 2048) : 32);
        } else if (command == "keygen" && argc >= 3 && argc <= 6) {
            unsigned bits = argc >= 4 ? readCount(argv[3], 2048) : 128;
            auto kind = argc >= 5 ? readTest(argv[4]) : RsaService::TestKind::MillerRabin;
            long double probability = argc == 6 ? readProbability(argv[5]) : 0.999999L;
            RsaService service(kind, probability, bits);
            saveKeys(argv[2], service.generateKeys());
        } else if (command == "weak-keygen" && (argc == 3 || argc == 4)) {
            auto pair = VulnerableKeyGenerator::generate(argc == 4 ? readCount(argv[3], 2048) : 32);
            saveKeys(argv[2], pair);
            std::cout << "Deliberately Wiener-vulnerable key pair\n";
        } else if ((command == "encrypt" || command == "decrypt") && (argc == 5 || argc == 6)) {
            unsigned workers = argc == 6 ? readCount(argv[5], 16) : 2;
            auto key = loadKey(argv[2],command == "decrypt");
            auto job = command == "encrypt" ? RsaService::encryptFile(argv[3],argv[4],{key.n,key.exponent},workers)
                                             : RsaService::decryptFile(argv[3],argv[4],{key.n,key.exponent,key.p,key.q},workers);
            job.get();
            std::cout << "File operation: OK\n";
        } else if (command == "attack" && argc == 3) {
            auto key = loadKey(argv[2],false);
            printAttack(WienerAttack::run({key.n,key.exponent}));
        } else { help(); throw std::invalid_argument("Invalid command"); }
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n'; return 1;
    }
    return 0;
}
