#pragma once

#include "types.hpp"
#include <utility>

struct BezoutResult { Big gcd; Big x; Big y; };

class Arithmetic {
public:
    static Big gcd(Big a, Big b);
    static Big lcm(const Big& a, const Big& b);
    static BezoutResult extendedGcd(Big a, Big b);
    static Big binaryGcd(Big a, Big b);
    static Big powerMod(Big base, Big degree, const Big& modulus);
    static int jacobi(Big a, Big n);
    static int legendre(const Big& a, const Big& prime);
    static Big phiDefinition(std::uint32_t n);
    static Big phiFactorization(const Big& n);
    static Big phiFourier(std::uint32_t n);
    static Big carmichael(const Big& n);
    static std::vector<std::pair<Big, unsigned>> factorize(Big n);
    static Big inverse(const Big& a, const Big& modulus);
    static Big integerSqrt(const Big& n);
    static Big chineseRemainder(const std::vector<Big>& remainders,
                                 const std::vector<Big>& moduli);
};
