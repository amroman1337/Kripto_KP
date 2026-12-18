#pragma once

#include <gmpxx.h>
#include <cstdint>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

using Big = mpz_class;
using Bytes = std::vector<std::uint8_t>;

struct PublicKey { Big n; Big e; };
struct PrivateKey { Big n; Big d; Big p = 0; Big q = 0; };
struct KeyPair { PublicKey publicKey; PrivateKey privateKey; Big p; Big q; Big phi; };

inline Big absolute(Big value) { return value < 0 ? -value : value; }

inline std::size_t bitLength(Big value) {
    value = absolute(value);
    std::size_t bits = 0;
    while (value > 0) { value >>= 1; ++bits; }
    return bits;
}

inline Big parseBig(const std::string& text) {
    if (text.empty()) throw std::invalid_argument("Empty integer");
    std::size_t begin = text[0] == '-' ? 1 : 0;
    if (begin == text.size()) throw std::invalid_argument("Invalid integer");
    for (std::size_t i = begin; i < text.size(); ++i) {
        if (text[i] < '0' || text[i] > '9') throw std::invalid_argument("Invalid integer");
    }
    return Big(text, 10);
}

inline Big fromBytes(const std::uint8_t* data, std::size_t size) {
    Big result = 0;
    for (std::size_t i = 0; i < size; ++i) { result <<= 8; result += data[i]; }
    return result;
}

inline Bytes toBytes(Big value, std::size_t size) {
    if (value < 0) throw std::invalid_argument("Negative byte value");
    Bytes result(size);
    for (std::size_t i = size; i > 0; --i) {
        Big byte = value & 255;
        result[i - 1] = static_cast<std::uint8_t>(byte.get_ui());
        value >>= 8;
    }
    if (value != 0) throw std::overflow_error("Integer does not fit the byte block");
    return result;
}

class Random {
    std::mt19937_64 engine;
public:
    Random() {
        std::random_device source;
        std::seed_seq seed{source(), source(), source(), source(), source(), source(), source(), source()};
        engine.seed(seed);
    }
    Big bits(std::size_t count) {
        Big value = 0;
        for (std::size_t done = 0; done < count; done += 32) {
            value <<= 32;
            value += static_cast<unsigned long>(engine() & 0xffffffffULL);
        }
        if (count % 32 != 0) value &= (Big(1) << count) - 1;
        return value;
    }
    Big below(const Big& limit) {
        if (limit <= 0) throw std::invalid_argument("Invalid random range");
        std::size_t count = bitLength(Big(limit - 1));
        Big value;
        do { value = bits(count); } while (value >= limit);
        return value;
    }
};
