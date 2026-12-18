#include "rsa.hpp"
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <limits>

namespace {
void put64(std::ostream& output, std::uint64_t value) {
    std::array<char, 8> bytes{};
    for (int i = 7; i >= 0; --i) { bytes[i] = static_cast<char>(value); value >>= 8; }
    output.write(bytes.data(), bytes.size());
}

std::uint64_t get64(std::istream& input) {
    std::array<unsigned char, 8> bytes{};
    if (!input.read(reinterpret_cast<char*>(bytes.data()), bytes.size())) throw std::runtime_error("Incomplete header");
    std::uint64_t value = 0;
    for (auto byte : bytes) value = (value << 8) | byte;
    return value;
}

void processFile(const std::string& inputPath, const std::string& outputPath,
                 const Big& n, const Big& exponent, bool decoding, unsigned workers,
                 const Big& p = Big(0), const Big& q = Big(0)) {
    if (workers < 1 || workers > 16) throw std::invalid_argument("Workers must be 1..16");
    std::size_t bits = bitLength(n);
    if (n <= 255 || bits > 4096 || exponent <= 0 || (!decoding && exponent == 1) || exponent >= n) {
        throw std::invalid_argument("Unsupported RSA file key");
    }
    if (std::filesystem::exists(outputPath)) throw std::runtime_error("Output already exists");
    std::ifstream input(inputPath, std::ios::binary);
    if (!input) throw std::runtime_error("Cannot open input file");
    input.seekg(0, std::ios::end);
    auto position = input.tellg();
    if (position < 0) throw std::runtime_error("Cannot determine input size");
    std::uint64_t fileSize = static_cast<std::uint64_t>(position);
    input.seekg(0);
    std::size_t plainSize = (bits - 1) / 8;
    std::size_t cipherSize = (bits + 7) / 8;
    PrivateKey privateKey{n,exponent,p,q};
    if (decoding && (p != 0 || q != 0)) RsaService::decrypt(Big(0),privateKey);
    std::uint64_t originalSize = fileSize;
    if (decoding) {
        std::array<char, 8> magic{};
        if (!input.read(magic.data(), magic.size()) || std::string(magic.data(), magic.size()) != "RSALAB02") {
            throw std::runtime_error("Unknown RSA file format");
        }
        originalSize = get64(input);
        std::uint64_t storedSize = get64(input);
        if (storedSize != cipherSize) throw std::runtime_error("Different modulus size");
        Bytes modulus(cipherSize);
        if (!input.read(reinterpret_cast<char*>(modulus.data()), modulus.size())
            || fromBytes(modulus.data(), modulus.size()) != n) throw std::runtime_error("Different RSA modulus");
        std::uint64_t blocks = originalSize / plainSize + (originalSize % plainSize != 0);
        std::uint64_t headerSize = 24 + cipherSize;
        if (fileSize < headerSize || blocks > (std::numeric_limits<std::uint64_t>::max() - headerSize) / cipherSize
            || fileSize != headerSize + blocks * cipherSize) throw std::runtime_error("Invalid encrypted length");
    }
    std::ofstream output(outputPath, std::ios::binary);
    if (!output) throw std::runtime_error("Cannot create output file");
    try {
        if (!decoding) {
            output.write("RSALAB02", 8); put64(output, originalSize); put64(output, cipherSize);
            Bytes modulus = toBytes(n, cipherSize);
            output.write(reinterpret_cast<const char*>(modulus.data()), modulus.size());
            if (!output) throw std::runtime_error("Header write error");
        }
        std::uint64_t remaining = originalSize;
        std::size_t maxBlocks = 65536 / cipherSize;
        while (remaining > 0) {
            std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, maxBlocks * plainSize));
            std::size_t blocks = take / plainSize + (take % plainSize != 0);
            Bytes source(decoding ? blocks * cipherSize : blocks * plainSize, 0);
            std::size_t readSize = decoding ? source.size() : take;
            if (!input.read(reinterpret_cast<char*>(source.data()), readSize)) throw std::runtime_error("File read error");
            Bytes target(decoding ? blocks * plainSize : blocks * cipherSize);
            auto work = [&](std::size_t begin, std::size_t end) {
                std::size_t inSize = decoding ? cipherSize : plainSize;
                std::size_t outSize = decoding ? plainSize : cipherSize;
                for (std::size_t i = begin; i < end; ++i) {
                    Big value = fromBytes(source.data() + i * inSize, inSize);
                    if (value >= n) throw std::runtime_error("RSA block is outside the modulus");
                    Big transformed = decoding ? RsaService::decrypt(value,privateKey)
                                               : Arithmetic::powerMod(value,exponent,n);
                    Bytes bytes = toBytes(transformed,outSize);
                    std::copy(bytes.begin(), bytes.end(), target.begin() + i * outSize);
                }
            };
            if (workers > 1 && blocks >= workers) {
                std::vector<std::future<void>> jobs;
                jobs.reserve(workers);
                for (unsigned i = 0; i < workers; ++i) jobs.push_back(std::async(std::launch::async,
                    work, blocks * i / workers, blocks * (i + 1) / workers));
                for (auto& job : jobs) job.get();
            } else work(0, blocks);
            if (decoding) {
                for (std::size_t i = take; i < target.size(); ++i) if (target[i] != 0) throw std::runtime_error("Invalid zero tail");
                target.resize(take);
            }
            if (!output.write(reinterpret_cast<const char*>(target.data()), target.size())) throw std::runtime_error("File write error");
            remaining -= take;
        }
        output.close();
        if (!output) throw std::runtime_error("File close error");
    } catch (...) {
        output.close();
        std::error_code error;
        std::filesystem::remove(outputPath, error);
        throw;
    }
}
}

std::future<void> RsaService::encryptFile(std::string input, std::string output,
                                         PublicKey key, unsigned workers) {
    return std::async(std::launch::async,
        [input = std::move(input), output = std::move(output), key = std::move(key), workers] {
            processFile(input, output, key.n, key.e, false, workers);
        });
}

std::future<void> RsaService::decryptFile(std::string input, std::string output,
                                         PrivateKey key, unsigned workers) {
    return std::async(std::launch::async,
        [input = std::move(input), output = std::move(output), key = std::move(key), workers] {
            processFile(input, output, key.n, key.d, true, workers, key.p, key.q);
        });
}
