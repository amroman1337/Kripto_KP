#include "../src/files.hpp"
#include <iostream>
#include <sstream>

void check(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

template<class Work>
void mustFail(Work work) {
    bool failed = false;
    try { work(); } catch (const std::exception&) { failed = true; }
    check(failed, "Expected an error");
}

Bytes testKey(Algorithm algorithm) {
    return fromHex(algorithm == Algorithm::DES ? "133457799bbcdff1"
        : algorithm == Algorithm::TripleDES ? "0123456789abcdeffedcba987654321089abcdef01234567"
        : "000102030405060708090a0b0c0d0e0f");
}

std::string run(const std::string& data, Algorithm algorithm, Mode mode,
                Padding padding, unsigned workers, bool decoding,
                std::size_t originalSize) {
    auto cipher = makeCipher(algorithm, testKey(algorithm));
    Bytes iv(mode == Mode::ECB ? 0 : cipher->blockSize(), 7);
    Bytes delta(mode == Mode::RandomDelta ? cipher->blockSize() : 0, 3);
    SymmetricContext context(cipher, mode, padding, iv, delta, workers);
    std::istringstream input(data);
    std::ostringstream output;
    context.run(input, output, data.size(), originalSize, decoding);
    return output.str();
}

void testBlocks() {
    Bytes plain = fromHex("0123456789abcdef");
    Des des(fromHex("133457799bbcdff1"));
    check(toHex(des.encrypt(plain)) == "85e813540f0ab405", "DES known-answer test");
    check(des.decrypt(des.encrypt(plain)) == plain, "DES inverse");
    TripleDes two(fromHex("0123456789abcdeffedcba9876543210"));
    TripleDes three(fromHex("0123456789abcdeffedcba987654321089abcdef01234567"));
    check(toHex(two.encrypt(plain)) == "1a4d672dca6cb335", "Two-key EDE vector");
    check(toHex(three.encrypt(plain)) == "691747fd88b6d228", "Three-key EDE vector");
    check(two.decrypt(two.encrypt(plain)) == plain, "Two-key inverse");
    check(three.decrypt(three.encrypt(plain)) == plain, "Three-key inverse");
    TripleDes repeated(fromHex("133457799bbcdff1133457799bbcdff1133457799bbcdff1"));
    check(repeated.encrypt(plain) == des.encrypt(plain), "EDE with equal keys equals DES");
    const std::array<std::string, 3> expected = {
        "35a63657d179538ca9de13be8b9e8548", "f8c3c3a1969757657863117944ef2979",
        "1e39d733e214ce2875e4bf7c21c89ee6"};
    for (std::size_t i = 0; i < 3; ++i) {
        Bytes key(16 + i * 8);
        for (std::size_t j = 0; j < key.size(); ++j) key[j] = static_cast<std::uint8_t>(j);
        Deal deal(key);
        Bytes block = fromHex("000102030405060708090a0b0c0d0e0f");
        check(toHex(deal.encrypt(block)) == expected[i], "DEAL independent DES-based vector");
        check(deal.decrypt(deal.encrypt(block)) == block, "DEAL inverse");
    }
    mustFail([] { Des cipher(Bytes(7)); });
    mustFail([] { TripleDes cipher(Bytes(8)); });
    mustFail([] { Deal cipher(Bytes(20)); });
    mustFail([&] { des.encrypt(Bytes(7)); });
    std::cout << "Block vectors and key sizes: OK\n";
}

void testModes() {
    std::size_t cases = 0;
    for (int a = 0; a < 3; ++a) {
        Algorithm algorithm = static_cast<Algorithm>(a);
        std::size_t block = a == 2 ? 16 : 8;
        const std::vector<std::size_t> lengths = {0, 1, block - 1, block, block + 1, 257, 65536, 65553};
        for (int m = 0; m < 7; ++m) {
            Mode mode = static_cast<Mode>(m);
            for (int p = 0; p < 4; ++p) {
                Padding padding = static_cast<Padding>(p);
                for (std::size_t length : lengths) {
                    std::string plain(length, '\0');
                    for (std::size_t i = 0; i < length; ++i) plain[i] = static_cast<char>((i * 37 + 11) & 255);
                    if (length > 1) plain[length - 1] = plain[length - 2] = '\0';
                    std::string encrypted = run(plain, algorithm, mode, padding, 2, false, length);
                    check(encrypted.size() == bodySize(length, block, padding), "Body size");
                    check(run(encrypted, algorithm, mode, padding, 2, true, length) == plain, "Mode inverse");
                    check(run(encrypted, algorithm, mode, padding, 1, true, length) == plain, "Sequential inverse");
                    if (padding != Padding::ISO10126) {
                        check(run(plain, algorithm, mode, padding, 1, false, length) == encrypted,
                              "Parallel and sequential ciphertext differ");
                    }
                    ++cases;
                }
            }
        }
    }
    std::cout << "Algorithms x modes x paddings x lengths: " << cases << " cases OK\n";
}

void testFiles(const std::filesystem::path& directory) {
    const std::array<std::string, 5> names = {"message.txt", "image.jpg", "sound.wav", "zeros.bin", "empty.bin"};
    std::size_t cases = 0;
    for (int a = 0; a < 3; ++a) {
        for (int m = 0; m < 7; ++m) {
            for (int p = 0; p < 4; ++p) {
                Options options;
                options.algorithm = static_cast<Algorithm>(a);
                options.mode = static_cast<Mode>(m);
                options.padding = static_cast<Padding>(p);
                Bytes key = testKey(options.algorithm);
                std::string source = (std::filesystem::path("samples") / names[cases % names.size()]).string();
                std::string encrypted = (directory / "sample.clab").string();
                std::string restored = (directory / "restored.bin").string();
                encryptFile(source, encrypted, key, options).get();
                decryptFile(encrypted, restored, key).get();
                check(sameFiles(source, restored), "File restoration");
                mustFail([&] { encryptFile(source, encrypted, key, options).get(); });
                std::filesystem::remove(encrypted);
                std::filesystem::remove(restored);
                ++cases;
            }
        }
    }
    std::cout << "File format, all 84 combinations and overwrite rejection: OK\n";
}

void testErrors(const std::filesystem::path& directory) {
    auto cipher = makeCipher(Algorithm::DES, testKey(Algorithm::DES));
    mustFail([&] { SymmetricContext context(cipher, Mode::CBC, Padding::PKCS7, {}, {}, 2); });
    mustFail([&] { SymmetricContext context(cipher, Mode::ECB, Padding::PKCS7, {}, {}, 0); });
    mustFail([&] { SymmetricContext context(cipher, Mode::RandomDelta, Padding::PKCS7, Bytes(8), Bytes(8), 2); });
    mustFail([] { fromHex("abc"); });
    mustFail([] { fromHex("zz"); });
    std::string bad = (directory / "bad.clab").string();
    std::string restored = (directory / "bad.restored").string();
    {
        std::ofstream output(bad, std::ios::binary);
        output << "not an encrypted file";
    }
    mustFail([&] { decryptFile(bad, restored, testKey(Algorithm::DES)).get(); });
    check(!std::filesystem::exists(restored), "Malformed header created an output");
    std::filesystem::remove(bad);
    Options options;
    options.mode = Mode::ECB;
    encryptFile("samples/message.txt", bad, testKey(Algorithm::DES), options).get();
    mustFail([&] { decryptFile(bad, restored, Bytes(7)).get(); });
    auto size = std::filesystem::file_size(bad);
    std::filesystem::resize_file(bad, size - 1);
    mustFail([&] { decryptFile(bad, restored, testKey(Algorithm::DES)).get(); });
    std::filesystem::remove(bad);
    std::string plain = "A";
    std::string encrypted = run(plain, Algorithm::DES, Mode::ECB, Padding::PKCS7, 1, false, 1);
    Bytes wrong = cipher->encrypt(Bytes(8, 0));
    encrypted.assign(reinterpret_cast<const char*>(wrong.data()), wrong.size());
    mustFail([&] { run(encrypted, Algorithm::DES, Mode::ECB, Padding::PKCS7, 2, true, 1); });
    std::cout << "Invalid input, truncated container and padding errors: OK\n";
}

int main() {
    namespace fs = std::filesystem;
    fs::path directory;
    try {
        std::error_code tempError;
        fs::path parent = fs::temp_directory_path(tempError);
        if (tempError) parent = fs::current_path();
        for (int i = 0; i < 20; ++i) {
            auto candidate = parent / ("cryptolab_" + toHex(randomBytes(8)));
            if (fs::create_directory(candidate)) { directory = candidate; break; }
        }
        if (directory.empty()) throw std::runtime_error("Cannot create test directory");
        testBlocks();
        testModes();
        testFiles(directory);
        testErrors(directory);
        fs::remove_all(directory);
        std::cout << "ALL TESTS PASSED\n";
    } catch (const std::exception& error) {
        std::error_code ignored;
        if (!directory.empty()) fs::remove_all(directory, ignored);
        std::cerr << "TEST FAILED: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
