#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

using Bytes = std::vector<std::uint8_t>;

inline std::uint64_t load64(const std::uint8_t* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) | data[i];
    }
    return value;
}

inline void store64(std::uint64_t value, std::uint8_t* data) {
    for (int i = 7; i >= 0; --i) {
        data[i] = static_cast<std::uint8_t>(value);
        value >>= 8;
    }
}

inline Bytes xorBytes(const Bytes& a, const Bytes& b) {
    if (a.size() != b.size()) {
        throw std::invalid_argument("Different byte array sizes");
    }
    Bytes result(a.size());
    for (std::size_t i = 0; i < a.size(); ++i) {
        result[i] = a[i] ^ b[i];
    }
    return result;
}

inline Bytes fromHex(const std::string& text) {
    if (text.size() % 2 != 0) {
        throw std::invalid_argument("Odd hex string length");
    }
    auto digit = [](char value) {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        throw std::invalid_argument("Invalid hex digit");
    };
    Bytes result(text.size() / 2);
    for (std::size_t i = 0; i < result.size(); ++i) {
        result[i] = static_cast<std::uint8_t>(digit(text[2 * i]) * 16 + digit(text[2 * i + 1]));
    }
    return result;
}

inline std::string toHex(const Bytes& bytes) {
    const char* digits = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (auto value : bytes) {
        result += digits[value >> 4];
        result += digits[value & 15];
    }
    return result;
}

inline Bytes randomBytes(std::size_t size) {
    std::random_device source;
    std::uniform_int_distribution<unsigned> distribution(0, 255);
    Bytes result(size);
    for (auto& value : result) {
        value = static_cast<std::uint8_t>(distribution(source));
    }
    return result;
}
