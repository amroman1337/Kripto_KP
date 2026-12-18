#pragma once

#include "primality.hpp"
#include <future>
#include <memory>
#include <optional>

struct EncryptedData { Bytes bytes; std::size_t originalSize; };

class RsaService {
public:
    enum class TestKind { Fermat, SolovayStrassen, MillerRabin };

    class KeyGenerator {
        TestKind kind;
        long double probability;
        std::size_t primeBits;
        std::unique_ptr<PrimalityTest> selected;
        Random random;
        Big generatePrime();
    public:
        KeyGenerator(TestKind kind, long double probability, std::size_t primeBits);
        KeyPair generate();
        static Big fermatDistance(const Big& p, const Big& q);
        static bool belowWienerBound(const Big& d, const Big& n);
    };

private:
    KeyGenerator generator;
    std::optional<KeyPair> current;

public:
    RsaService(TestKind kind, long double probability, std::size_t primeBits);
    const KeyPair& generateKeys();
    const KeyPair& keys() const;
    Big encrypt(const Big& message) const;
    Big decrypt(const Big& message) const;
    EncryptedData encrypt(const Bytes& data) const;
    Bytes decrypt(const EncryptedData& data) const;
    static Big encrypt(const Big& message, const PublicKey& key);
    static Big decrypt(const Big& message, const PrivateKey& key);
    static std::future<void> encryptFile(std::string input, std::string output,
                                         PublicKey key, unsigned workers = 2);
    static std::future<void> decryptFile(std::string input, std::string output,
                                         PrivateKey key, unsigned workers = 2);
};
