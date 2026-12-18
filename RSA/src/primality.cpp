#include "primality.hpp"

TestPlan ProbabilisticTest::plan(long double probability) const {
    if (!(probability >= 0.5L && probability < 1)) {
        throw std::invalid_argument("Probability must be from 0.5 inclusive to 1 exclusive");
    }
    unsigned count = 0;
    long double error = 1;
    while (error > 1 - probability) { error *= iterationError(); ++count; }
    return {count,boundKnown(),boundKnown() ? error : -1};
}

bool ProbabilisticTest::checkBase(const Big& n, const Big& base) const {
    if (n < 5 || (n & 1) == 0 || base < 2 || base > n - 2) {
        throw std::invalid_argument("One iteration needs odd n >= 5 and 2 <= base <= n-2");
    }
    return iteration(n,base);
}

PrimeResult ProbabilisticTest::test(const Big& n, long double probability) const {
    TestPlan settings = plan(probability);
    if (n == 2 || n == 3) return {true,0,true,0};
    if (n < 2 || (n & 1) == 0) return {false,0,true,0};
    Random random;
    for (unsigned i = 0; i < settings.rounds; ++i) {
        Big base = random.below(Big(n - 3)) + 2;
        if (!iteration(n, base)) return {false, i + 1, true, 0};
    }
    return {true,settings.rounds,settings.errorBoundKnown,settings.errorBound};
}

bool FermatTest::iteration(const Big& n, const Big& base) const {
    return Arithmetic::gcd(base, n) == 1 && Arithmetic::powerMod(base, Big(n - 1), n) == 1;
}

bool SolovayStrassenTest::iteration(const Big& n, const Big& base) const {
    if (Arithmetic::gcd(base,n) != 1) return false;
    int symbol = Arithmetic::jacobi(base, n);
    if (symbol == 0) return false;
    Big expected = symbol == -1 ? Big(n - 1) : Big(symbol);
    return Arithmetic::powerMod(base, Big((n - 1) / 2), n) == expected;
}

std::pair<Big,unsigned> MillerRabinTest::decompose(const Big& n) {
    if (n < 3 || (n & 1) == 0) throw std::invalid_argument("Miller decomposition needs odd n >= 3");
    Big degree = n - 1;
    unsigned shift = 0;
    while ((degree & 1) == 0) { degree >>= 1; ++shift; }
    return {degree,shift};
}

bool MillerRabinTest::iteration(const Big& n, const Big& base) const {
    if (Arithmetic::gcd(base,n) != 1) return false;
    auto parts = decompose(n);
    Big value = Arithmetic::powerMod(base,parts.first,n);
    if (value == 1 || value == n - 1) return true;
    for (unsigned i = 1; i < parts.second; ++i) {
        value = value * value % n;
        if (value == n - 1) return true;
        if (value == 1) return false;
    }
    return false;
}
