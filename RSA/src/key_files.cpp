#include "key_files.hpp"
#include "rsa.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>

StoredKey loadKey(const std::string& path, bool privateKey) {
    std::ifstream input(path);
    if (!input) throw std::runtime_error("Cannot open key file");
    std::string tag, n, exponent, p, q, extra;
    if (!(input >> tag >> n >> exponent)) {
        throw std::runtime_error("Invalid key file format");
    }
    if (!privateKey && tag != "RSA_PUBLIC_1") throw std::runtime_error("Expected a public key");
    if (privateKey && tag != "RSA_PRIVATE_1" && tag != "RSA_PRIVATE_2") {
        throw std::runtime_error("Expected a private key");
    }
    if (tag == "RSA_PRIVATE_2" && !(input >> p >> q)) throw std::runtime_error("Missing private factors");
    if (input >> extra) throw std::runtime_error("Unexpected key data");
    if (input.bad() || n.size() > 2000 || exponent.size() > 2000 || p.size() > 2000 || q.size() > 2000) {
        throw std::runtime_error("Invalid key data");
    }
    StoredKey key{parseBig(n),parseBig(exponent),p.empty() ? Big(0) : parseBig(p),q.empty() ? Big(0) : parseBig(q)};
    if (tag == "RSA_PRIVATE_2") {
        if (key.p <= 1 || key.q <= 1) throw std::runtime_error("Invalid private factors");
        RsaService::decrypt(Big(0),{key.n,key.exponent,key.p,key.q});
    }
    return key;
}

void saveKeys(const std::string& prefix, const KeyPair& pair) {
    std::string publicPath = prefix + ".public", privatePath = prefix + ".private";
    if (std::filesystem::exists(publicPath) || std::filesystem::exists(privatePath)) {
        throw std::runtime_error("Key files already exist");
    }
    std::ofstream publicFile(publicPath), privateFile(privatePath);
    try {
        if (!publicFile || !privateFile) throw std::runtime_error("Cannot create key files");
        publicFile << "RSA_PUBLIC_1\n" << pair.publicKey.n << '\n' << pair.publicKey.e << '\n';
        privateFile << "RSA_PRIVATE_2\n" << pair.privateKey.n << '\n' << pair.privateKey.d
                    << '\n' << pair.p << '\n' << pair.q << '\n';
        publicFile.close(); privateFile.close();
        if (!publicFile || !privateFile) throw std::runtime_error("Cannot finish key files");
    } catch (...) {
        publicFile.close(); privateFile.close();
        std::error_code error;
        std::filesystem::remove(publicPath,error);
        std::filesystem::remove(privatePath,error);
        throw;
    }
    std::cout << "Saved " << publicPath << " and " << privatePath << '\n';
}
