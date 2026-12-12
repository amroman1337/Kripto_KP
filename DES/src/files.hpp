#pragma once

#include "context.hpp"
#include <filesystem>
#include <fstream>
#include <limits>

struct Options {
    Algorithm algorithm = Algorithm::DES;
    Mode mode = Mode::CBC;
    Padding padding = Padding::PKCS7;
    unsigned workers = 2;
};

struct FileInfo {
    Options options;
    std::uint64_t size = 0;
    std::uint8_t keySize = 0;
    std::uint8_t block = 0;
    Bytes iv;
    Bytes delta;
};

inline std::uint64_t streamSize(std::ifstream& input) {
    input.seekg(0, std::ios::end);
    auto size = input.tellg();
    if (size < 0) {
        throw std::runtime_error("Cannot determine input file size");
    }
    input.seekg(0);
    return static_cast<std::uint64_t>(size);
}

inline std::uint64_t bodySize(std::uint64_t size, std::size_t block, Padding padding) {
    std::uint64_t extra = block - size % block;
    if (padding == Padding::Zeros && extra == block) {
        extra = 0;
    }
    if (size > std::numeric_limits<std::uint64_t>::max() - extra) {
        throw std::runtime_error("File is too large");
    }
    return size + extra;
}

inline void writeHeader(std::ostream& output, const FileInfo& info) {
    Bytes header = {'C','R','Y','P','T','L','A','B', 1,
        static_cast<std::uint8_t>(info.options.algorithm),
        static_cast<std::uint8_t>(info.options.mode),
        static_cast<std::uint8_t>(info.options.padding), info.keySize, info.block,
        static_cast<std::uint8_t>(info.iv.size()), static_cast<std::uint8_t>(info.delta.size())};
    header.resize(24);
    store64(info.size, header.data() + 16);
    header.insert(header.end(), info.iv.begin(), info.iv.end());
    header.insert(header.end(), info.delta.begin(), info.delta.end());
    if (!output.write(reinterpret_cast<const char*>(header.data()), header.size())) {
        throw std::runtime_error("Can't write file header");
    }
}

inline FileInfo readHeader(std::istream& input) {
    Bytes header(24);
    if (!input.read(reinterpret_cast<char*>(header.data()), header.size())) {
        throw std::runtime_error("Incomplete encrypted file header");
    }
    const std::string magic = "CRYPTLAB";
    if (!std::equal(magic.begin(), magic.end(), header.begin()) || header[8] != 1) {
        throw std::runtime_error("Unknown file format");
    }
    if (header[9] > 2 || header[10] > 6 || header[11] > 3) {
        throw std::runtime_error("Invalid algorithm, mode or padding in header");
    }
    FileInfo info;
    info.options.algorithm = static_cast<Algorithm>(header[9]);
    info.options.mode = static_cast<Mode>(header[10]);
    info.options.padding = static_cast<Padding>(header[11]);
    info.keySize = header[12];
    info.block = header[13];
    info.size = load64(header.data() + 16);
    std::size_t block = info.options.algorithm == Algorithm::DEAL ? 16 : 8;
    bool keyValid = info.options.algorithm == Algorithm::DES ? info.keySize == 8
        : info.keySize == 16 || info.keySize == 24
            || (info.options.algorithm == Algorithm::DEAL && info.keySize == 32);
    if (!keyValid || info.block != block
        || header[14] != (info.options.mode == Mode::ECB ? 0 : block)
        || header[15] != (info.options.mode == Mode::RandomDelta ? block : 0)) {
        throw std::runtime_error("Invalid key, block, IV or delta length in header");
    }
    info.iv.resize(header[14]);
    info.delta.resize(header[15]);
    if ((!info.iv.empty() && !input.read(reinterpret_cast<char*>(info.iv.data()), info.iv.size()))
        || (!info.delta.empty() && !input.read(reinterpret_cast<char*>(info.delta.data()), info.delta.size()))) {
        throw std::runtime_error("Incomplete IV or delta");
    }
    if (!info.delta.empty() && (info.delta.back() & 1) == 0) {
        throw std::runtime_error("RandomDelta step must be odd");
    }
    return info;
}

inline void processFile(const std::string& inputPath, const std::string& outputPath,
                        const Bytes& key, Options options, bool decoding) {
    namespace fs = std::filesystem;
    if (fs::exists(outputPath)) {
        throw std::runtime_error("Output already exists: " + outputPath);
    }
    std::ifstream input(inputPath, std::ios::binary);
    if (!input) {
        throw std::runtime_error("Cannot open input: " + inputPath);
    }
    std::uint64_t size = streamSize(input);
    FileInfo info;
    if (decoding) {
        info = readHeader(input);
        auto position = input.tellg();
        if (position < 0 || static_cast<std::uint64_t>(position) > size) {
            throw std::runtime_error("Invalid file header length");
        }
        size -= static_cast<std::uint64_t>(position);
        if (size != bodySize(info.size, info.block, info.options.padding)) {
            throw std::runtime_error("Encrypted file length doen't match header");
        }
        if (key.size() != info.keySize) {
            throw std::invalid_argument("Key length doesn't match the file");
        }
        options.algorithm = info.options.algorithm;
        options.mode = info.options.mode;
        options.padding = info.options.padding;
    } else {
        info.options = options;
        info.size = size;
        info.keySize = static_cast<std::uint8_t>(key.size());
        info.block = options.algorithm == Algorithm::DEAL ? 16 : 8;
        info.iv = options.mode == Mode::ECB ? Bytes{} : randomBytes(info.block);
        if (options.mode == Mode::RandomDelta) {
            info.delta = randomBytes(info.block);
            info.delta.back() |= 1;
        }
    }
    auto cipher = makeCipher(options.algorithm, key);
    SymmetricContext context(cipher, options.mode, options.padding, info.iv, info.delta, options.workers);
    std::ofstream output(outputPath, std::ios::binary);
    if (!output) {
        throw std::runtime_error("Cannot create output: " + outputPath);
    }
    try {
        if (!decoding) {
            writeHeader(output, info);
        }
        context.run(input, output, size, info.size, decoding);
        output.close();
        if (!output) {
            throw std::runtime_error("Cannot finish output file");
        }
    } catch (...) {
        output.close();
        std::error_code error;
        fs::remove(outputPath, error);
        throw;
    }
}

inline std::future<void> encryptFile(std::string input, std::string output,
                                     Bytes key, Options options = {}) {
    return std::async(std::launch::async,
        [input = std::move(input), output = std::move(output), key = std::move(key), options] {
            processFile(input, output, key, options, false);
        });
}

inline std::future<void> decryptFile(std::string input, std::string output,
                                     Bytes key, unsigned workers = 2) {
    return std::async(std::launch::async,
        [input = std::move(input), output = std::move(output), key = std::move(key), workers] {
            Options options;
            options.workers = workers;
            processFile(input, output, key, options, true);
        });
}

inline bool sameFiles(const std::string& first, const std::string& second) {
    std::ifstream a(first, std::ios::binary);
    std::ifstream b(second, std::ios::binary);
    if (!a || !b) {
        throw std::runtime_error("Can't open files");
    }
    std::array<char, 8192> left{};
    std::array<char, 8192> right{};
    while (true) {
        a.read(left.data(), left.size());
        b.read(right.data(), right.size());
        if (a.bad() || b.bad()) {
            throw std::runtime_error("Comparison read error");
        }
        if (a.gcount() != b.gcount() || !std::equal(left.begin(), left.begin() + a.gcount(), right.begin())) {
            return false;
        }
        if (a.gcount() == 0) {
            return true;
        }
    }
}
