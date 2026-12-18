#pragma once

#include "arithmetic.hpp"

struct PrimeResult {
    bool probable;
    unsigned iterations;
    bool errorBoundKnown;
    long double errorBound;
};

struct TestPlan { unsigned rounds; bool errorBoundKnown; long double errorBound; };

class PrimalityTest {
public:
    virtual PrimeResult test(const Big& n, long double probability) const = 0;
    virtual ~PrimalityTest() = default;
};

class ProbabilisticTest : public PrimalityTest {
protected:
    virtual bool iteration(const Big& n, const Big& base) const = 0;
    virtual long double iterationError() const = 0;
    virtual bool boundKnown() const { return true; }
public:
    TestPlan plan(long double probability) const;
    bool checkBase(const Big& n, const Big& base) const;
    PrimeResult test(const Big& n, long double probability) const final;
};

class FermatTest : public ProbabilisticTest {
protected:
    bool iteration(const Big& n, const Big& base) const override;
    long double iterationError() const override { return 0.5L; }
    bool boundKnown() const override { return false; }
};

class SolovayStrassenTest : public ProbabilisticTest {
protected:
    bool iteration(const Big& n, const Big& base) const override;
    long double iterationError() const override { return 0.5L; }
};

class MillerRabinTest : public ProbabilisticTest {
public:
    static std::pair<Big,unsigned> decompose(const Big& n);
protected:
    bool iteration(const Big& n, const Big& base) const override;
    long double iterationError() const override { return 0.25L; }
};
