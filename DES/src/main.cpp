#include "files.hpp"
#include <iostream>
#include <ostream>

Algorithm parseAlgorithm(const std::string& name) {
    if (name == "DES") return Algorithm::DES;
    if (name == "TripleDES") return Algorithm::TripleDES;
    if (name == "DEAL") return Algorithm::DEAL;
    throw std::invalid_argument("Algorithms: DES, TripleDES, DEAL");
}

Mode parseMode(const std::string& name) {
    const std::array<std::string, 7> names = {"ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "RandomDelta"};
    for (std::size_t i = 0; i < names.size(); ++i) {
        if (name == names[i]) return static_cast<Mode>(i);
    }
    throw std::invalid_argument("Modes: ECB, CBC, PCBC, CFB, OFB, CTR, RandomDelta");
}

Padding parsePadding(const std::string& name) {
    if (name == "Zeros") return Padding::Zeros;
    if (name == "ANSI_X923") return Padding::ANSI_X923;
    if (name == "PKCS7") return Padding::PKCS7;
    if (name == "ISO10126") return Padding::ISO10126;
    throw std::invalid_argument("Paddings: Zeros, ANSI_X923, PKCS7, ISO10126");
}

unsigned parseWorkers(const std::string& text) {
    if (text.empty() || text.size() > 2) {
        throw std::invalid_argument("Workers must be from 1 to 16");
    }
    unsigned value = 0;
    for (char digit : text) {
        if (digit < '0' || digit > '9') throw std::invalid_argument("Invalid worker count");
        value = value * 10 + static_cast<unsigned>(digit - '0');
    }
    if (value < 1 || value > 16) throw std::invalid_argument("Workers must be from 1 to 16");
    return value;
}

Bytes readKey(const std::string& path) {
    std::ifstream input(path);
    std::string text;
    if (!input) throw std::runtime_error("Cannot open key: " + path);
    char value;
    while (input.get(value)) {
        if (text.size() >= 66) throw std::invalid_argument("Key file is too long");
        text += value;
    }
    if (input.bad()) throw std::runtime_error("Cannot read key file");
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
    return fromHex(text);
}

void demo(const std::string& source, const std::string& destination) {
    namespace fs = std::filesystem;
    fs::create_directories(destination);
    const std::array<std::string, 3> names = {"DES", "TripleDES", "DEAL"};
    const std::array<std::string, 3> files = {"message.txt", "image.jpg", "sound.wav"};
    const std::array<std::string, 3> keys = {
        "133457799bbcdff1", "0123456789abcdeffedcba987654321089abcdef01234567",
        "000102030405060708090a0b0c0d0e0f"};
    const std::array<Mode, 3> modes = {Mode::CTR, Mode::CBC, Mode::RandomDelta};
    std::vector<std::future<void>> jobs;
    std::vector<std::pair<std::string, std::string>> checks;
    jobs.reserve(3);
    for (std::size_t i = 0; i < 3; ++i) {
        std::string plain = (fs::path(source) / files[i]).string();
        std::string encrypted = (fs::path(destination) / (names[i] + ".clab")).string();
        std::string restored = (fs::path(destination) / files[i]).string();
        Options options;
        options.algorithm = static_cast<Algorithm>(i);
        options.mode = modes[i];
        checks.emplace_back(plain, restored);
        jobs.push_back(std::async(std::launch::async, [plain, encrypted, restored, options, key = fromHex(keys[i])] {
            processFile(plain, encrypted, key, options, false);
            processFile(encrypted, restored, key, options, true);
        }));
    }
    for (std::size_t i = 0; i < jobs.size(); ++i) {
        jobs[i].get();
        if (!sameFiles(checks[i].first, checks[i].second)) {
            throw std::runtime_error("Demo comparison failed");
        }
        std::cout << names[i] << ": restored file matches original\n";
    }
}

void help() {
    std::cout << "encrypt <DES|TripleDES|DEAL> <mode> <padding> <key.txt> <input> <output> [workers]\n"
              << "decrypt <key.txt> <input.clab> <output> [workers]\n"
              << "keygen <DES|TripleDES|DEAL> <key.txt>\n"
              << "compare <first> <second>\n"
              << "demo [samples] [result]\n";
}

int main(int argc, char* argv[]) {
    try {
        if (argc < 2) {
            help();
            return 0;
        }
        std::string command = argv[1];
        if (command == "encrypt" && (argc == 8 || argc == 9)) {
            Options options;
            options.algorithm = parseAlgorithm(argv[2]);
            options.mode = parseMode(argv[3]);
            options.padding = parsePadding(argv[4]);
            if (argc == 9) options.workers = parseWorkers(argv[8]);
            auto job = encryptFile(argv[6], argv[7], readKey(argv[5]), options);
            std::cout << "Encryption started\n";
            job.get();
        } else if (command == "decrypt" && (argc == 5 || argc == 6)) {
            unsigned workers = argc == 6 ? parseWorkers(argv[5]) : 2;
            auto job = decryptFile(argv[3], argv[4], readKey(argv[2]), workers);
            std::cout << "Decryption started\n";
            job.get();
        } else if (command == "keygen" && argc == 4) {
            Algorithm algorithm = parseAlgorithm(argv[2]);
            if (std::filesystem::exists(argv[3])) throw std::runtime_error("Key file already exists");
            Bytes key = randomBytes(algorithm == Algorithm::DES ? 8 : algorithm == Algorithm::TripleDES ? 24 : 32);
            std::ofstream output(argv[3]);
            output << toHex(key) << '\n';
            output.close();
            if (!output) throw std::runtime_error("Cannot write key file");
        } else if (command == "compare" && argc == 4) {
            if (!sameFiles(argv[2], argv[3])) {
                std::cout << "Files differ\n";
                return 1;
            }
            std::cout << "Files are identical\n";
        } else if (command == "demo" && argc <= 4) {
            demo(argc >= 3 ? argv[2] : "samples", argc == 4 ? argv[3] : "result");
        } else {
            help();
            throw std::invalid_argument("Invalid command or argument count");
        }
        std::cout << "OK" << std::endl;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
