#pragma once

#include "arithmetic.hpp"

struct Fraction { Big numerator; Big denominator; };

struct WienerResult {
    bool found = false;
    Big d = 0;
    Big phi = 0;
    Big p = 0;
    Big q = 0;
    std::vector<Big> terms;
    std::vector<Fraction> convergents;
};

class WienerAttack {
public:
    static std::vector<Big> continuedFraction(Big numerator, Big denominator);
    static std::vector<Fraction> buildConvergents(const std::vector<Big>& terms);
    static WienerResult run(const PublicKey& key);
};

struct FermatResult {
    bool found = false;
    Big p = 0;
    Big q = 0;
    std::uint64_t steps = 0;
};

class FermatAttack {
public:
    static FermatResult run(const Big& n, std::uint64_t maxSteps);
};

class VulnerableKeyGenerator {
public:
    static KeyPair generate(std::size_t primeBits = 32, long double probability = 0.999999L);
};
