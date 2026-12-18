#pragma once

#include "types.hpp"

struct StoredKey {
    Big n;
    Big exponent;
    Big p = 0;
    Big q = 0;
};

StoredKey loadKey(const std::string& path, bool privateKey);
void saveKeys(const std::string& prefix, const KeyPair& pair);
