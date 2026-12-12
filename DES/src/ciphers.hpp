#pragma once

#include "bytes.hpp"
#include "des_tables.hpp"
#include <memory>

enum class Algorithm : std::uint8_t { DES, TripleDES, DEAL };

class BlockCipher {
public:
    virtual Bytes encrypt(const Bytes& block) const = 0;
    virtual Bytes decrypt(const Bytes& block) const = 0;
    virtual std::size_t blockSize() const = 0;
    virtual ~BlockCipher() = default;
};

class Des : public BlockCipher {
    std::array<std::uint64_t, 16> keys{};

    static std::uint64_t permute(std::uint64_t value, int width,
                                 const std::vector<int>& table) {
        std::uint64_t result = 0;
        for (int position : table) {
            result = (result << 1) | ((value >> (width - position)) & 1);
        }
        return result;
    }

    static std::uint32_t round(std::uint32_t value, std::uint64_t key) {
        std::uint64_t mixed = permute(value, 32, DesTables::expansion) ^ key;
        std::uint32_t result = 0;
        for (int i = 0; i < 8; ++i) {
            unsigned part = static_cast<unsigned>((mixed >> (42 - i * 6)) & 63);
            unsigned row = ((part & 32) >> 4) | (part & 1);
            unsigned column = (part >> 1) & 15;
            result = (result << 4) | DesTables::s[i][row][column];
        }
        return static_cast<std::uint32_t>(permute(result, 32, DesTables::p));
    }

public:
    explicit Des(const Bytes& key) {
        if (key.size() != 8) {
            throw std::invalid_argument("DES key must contain 8 bytes");
        }
        std::uint64_t selected = permute(load64(key.data()), 64, DesTables::pc1);
        std::uint32_t left = static_cast<std::uint32_t>(selected >> 28);
        std::uint32_t right = static_cast<std::uint32_t>(selected & 0x0fffffff);
        for (std::size_t i = 0; i < keys.size(); ++i) {
            int shift = DesTables::shifts[i];
            left = ((left << shift) | (left >> (28 - shift))) & 0x0fffffff;
            right = ((right << shift) | (right >> (28 - shift))) & 0x0fffffff;
            keys[i] = permute((std::uint64_t(left) << 28) | right, 56, DesTables::pc2);
        }
    }

    std::uint64_t run(std::uint64_t value, bool decoding) const {
        value = permute(value, 64, DesTables::ip);
        std::uint32_t left = static_cast<std::uint32_t>(value >> 32);
        std::uint32_t right = static_cast<std::uint32_t>(value);
        for (std::size_t i = 0; i < keys.size(); ++i) {
            std::uint64_t key = keys[decoding ? keys.size() - 1 - i : i];
            std::uint32_t next = left ^ round(right, key);
            left = right;
            right = next;
        }
        return permute((std::uint64_t(right) << 32) | left, 64, DesTables::fp);
    }

    Bytes transform(const Bytes& block, bool decoding) const {
        if (block.size() != 8) {
            throw std::invalid_argument("DES block must contain 8 bytes");
        }
        Bytes result(8);
        store64(run(load64(block.data()), decoding), result.data());
        return result;
    }

    Bytes encrypt(const Bytes& block) const override { return transform(block, false); }
    Bytes decrypt(const Bytes& block) const override { return transform(block, true); }
    std::size_t blockSize() const override { return 8; }
};

class TripleDes : public BlockCipher {
    std::vector<Des> parts;

public:
    explicit TripleDes(const Bytes& key) {
        if (key.size() != 16 && key.size() != 24) {
            throw std::invalid_argument("TripleDES key must contain 16 or 24 bytes");
        }
        parts.reserve(3);
        for (std::size_t i = 0; i < 3; ++i) {
            std::size_t start = (i % (key.size() / 8)) * 8;
            parts.emplace_back(Bytes(key.begin() + start, key.begin() + start + 8));
        }
    }

    Bytes transform(const Bytes& block, bool decoding) const {
        if (block.size() != 8) {
            throw std::invalid_argument("TripleDES block must contain 8 bytes");
        }
        std::uint64_t value = load64(block.data());
        if (decoding) {
            value = parts[0].run(parts[1].run(parts[2].run(value, true), false), true);
        } else {
            value = parts[2].run(parts[1].run(parts[0].run(value, false), true), false);
        }
        Bytes result(8);
        store64(value, result.data());
        return result;
    }

    Bytes encrypt(const Bytes& block) const override { return transform(block, false); }
    Bytes decrypt(const Bytes& block) const override { return transform(block, true); }
    std::size_t blockSize() const override { return 8; }
};

class Deal : public BlockCipher {
    std::vector<Des> rounds;

public:
    explicit Deal(const Bytes& key) {
        if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
            throw std::invalid_argument("DEAL key must contain 16, 24 or 32 bytes");
        }
        Des fixed(fromHex("0123456789abcdef"));
        std::size_t parts = key.size() / 8;
        std::size_t count = parts == 4 ? 8 : 6;
        rounds.reserve(count);
        std::uint64_t previous = 0;
        for (std::size_t i = 0; i < count; ++i) {
            std::uint64_t value = load64(key.data() + (i % parts) * 8) ^ previous;
            if (i >= parts) {
                value ^= std::uint64_t(1) << (63 - (i - parts));
            }
            previous = fixed.run(value, false);
            Bytes next(8);
            store64(previous, next.data());
            rounds.emplace_back(next);
        }
    }

    Bytes transform(const Bytes& block, bool decoding) const {
        if (block.size() != 16) {
            throw std::invalid_argument("DEAL block must contain 16 bytes");
        }
        std::uint64_t left = load64(block.data());
        std::uint64_t right = load64(block.data() + 8);
        for (std::size_t step = 0; step < rounds.size(); ++step) {
            std::size_t i = decoding ? rounds.size() - 1 - step : step;
            if (i % 2 == 0) {
                left ^= rounds[i].run(right, false);
            } else {
                right ^= rounds[i].run(left, false);
            }
        }
        Bytes result(16);
        store64(left, result.data());
        store64(right, result.data() + 8);
        return result;
    }

    Bytes encrypt(const Bytes& block) const override { return transform(block, false); }
    Bytes decrypt(const Bytes& block) const override { return transform(block, true); }
    std::size_t blockSize() const override { return 16; }
};

inline std::shared_ptr<const BlockCipher> makeCipher(Algorithm algorithm, const Bytes& key) {
    switch (algorithm) {
        case Algorithm::DES: return std::make_shared<Des>(key);
        case Algorithm::TripleDES: return std::make_shared<TripleDes>(key);
        case Algorithm::DEAL: return std::make_shared<Deal>(key);
    }
    throw std::invalid_argument("Unknown algorithm");
}
